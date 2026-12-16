import errno
import json
import os
import re
import sys
import estus_runtime

SOURCE = 'ethtool netlink eee-get; driver-reported, not physical link proof'
SOURCE_TEXT = 'ethtool --show-eee raw output, not parsed; the kernel lacks ethtool netlink EEE'
TEXT_BOUND = 2048
MODE_NAME = re.compile(r'[A-Za-z0-9_/.+-]{1,64}')


def usb_bus(bus):
    # BMC gadgets (cdc_ether, rndis_host) expose /sys/class/net/<if>/device on subsystem usb.
    return bus == 'usb'


def flag(reply, key):
    value = reply.get(key)
    if isinstance(value, bool) or value not in (0, 1):
        raise ValueError('EEE flag invalid')
    return value == 1


def mode_list(names):
    modes = list(names)
    if len(modes) > 16:
        raise ValueError('EEE mode array invalid')
    if any(not isinstance(mode, str) or not MODE_NAME.fullmatch(mode) for mode in modes):
        raise ValueError('EEE mode invalid')
    if len(set(modes)) != len(modes):
        raise ValueError('duplicate EEE mode')
    return modes


def eee_state(reply, supported):
    # `reply` is a decoded eee-get reply. Its `modes-ours` bitset carries the advertised modes
    # as set bits and the supported modes as its mask (`supported`); `modes-peer` is the link
    # partner's advertisement. The timer is reported only while TX LPI is enabled, as before.
    if not isinstance(reply, dict):
        raise ValueError('EEE reply invalid')
    result = {'enabled': flag(reply, 'enabled'), 'active': flag(reply, 'active')}
    result['tx_lpi_enabled'] = flag(reply, 'tx-lpi-enabled')
    if result['tx_lpi_enabled']:
        timer = reply.get('tx-lpi-timer')
        if isinstance(timer, bool) or not isinstance(timer, int) or not 0 <= timer <= 4294967295:
            raise ValueError('EEE timer invalid')
        result['tx_lpi_timer_us'] = timer
    result['supported_modes'] = mode_list(supported)
    result['advertised_modes'] = mode_list(reply.get('modes-ours', ()))
    result['peer_modes'] = mode_list(reply.get('modes-peer', ()))
    if not set(result['advertised_modes']) <= set(result['supported_modes']):
        raise ValueError('EEE advertised modes outside supported modes')
    return result


def read_eee(eth, dev):
    # Netlink first. Unavailable (no ethtool family or no EEE command in this kernel) falls
    # back to the raw `ethtool --show-eee` output: nothing is parsed from it.
    try:
        reply = eth.get('eee', dev)
        supported = getattr(reply.get('modes-ours'), 'mask', None) or []
        return {'structured': True, **eee_state(reply, supported), 'source': SOURCE}
    except eth.Unavailable:
        text = eth.raw_text(['--show-eee', dev])
        if len(text) > TEXT_BOUND:
            raise estus_runtime.BoundExceeded('EEE output exceeded bound')
        return {'structured': False, 'text': text, 'source': SOURCE_TEXT}


def failure_code(error):
    names = [cls.__name__ for cls in type(error).__mro__]
    if 'Unsupported' in names:
        return 'unsupported_platform'
    if 'PermissionDenied' in names:
        return 'permission_denied'
    if 'NotFound' in names:
        return 'target_not_found'
    if getattr(error, 'errno', None) == errno.ETIMEDOUT:
        return 'timeout'
    return 'dependency_unavailable'


def identity(p, policy):
    dev = p['interface']
    if not isinstance(dev, str) or dev != policy['interface'] or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', dev):
        raise ValueError('interface outside operator policy')
    base = '/sys/class/net/' + dev
    with open(base + '/address') as stream:
        address = stream.read(65)
    if len(address) > 64 or address.strip() != policy['mac']:
        raise ValueError('interface identity mismatch')
    if usb_bus(os.path.basename(os.path.realpath(base + '/device/subsystem'))):
        raise ValueError('USB gadget interface is not a physical NIC')
    link = base + '/device/driver'
    try:
        os.stat(link)
    except OSError:
        raise ValueError('driver link absent')
    driver = os.path.basename(os.path.realpath(link))
    if driver != policy['driver']:
        raise ValueError('driver outside reviewed policy')
    return dev, driver, 'software_model' if driver == 'estus_nic_model' else 'hardware'


def main():
    p = estus_runtime.request()[0]
    policy = estus_runtime.request()[1]
    if not isinstance(p, dict) or set(p) != {'interface'}:
        raise ValueError('closed EEE input required')
    dev, driver, scope = identity(p, policy)
    import estus_ethtool as eth
    try:
        state = read_eee(eth, dev)
    except eth.EthtoolError as error:
        print(json.dumps({'estus_error': {'code': failure_code(error)}}))
        sys.exit(1)
    estus_runtime.emit({'interface': dev, 'driver': driver, 'scope': scope, **state})


if __name__ == '__main__':
    main()
