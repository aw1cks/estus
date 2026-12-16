import errno
import json
import os
import re
import sys
import estus_runtime


SOURCE = 'ethtool netlink fec-get; driver-reported configuration and active encoding, not wire-level proof'
SOURCE_TEXT = 'ethtool --show-fec raw output, not parsed; the kernel lacks ethtool netlink FEC'
TEXT_BOUND = 2048

# The kernel names the FEC bits of the link-mode string set "None", "RS", "BASER" and "LLRS".
# "None" is the bit ETHTOOL_FEC_OFF sets: netlink cannot tell a disabled FEC from one the
# driver reports no control for (ETHTOOL_FEC_NONE sets no bit and reports no active mode).
MODES = {'none': 'off', 'rs': 'rs', 'baser': 'baser', 'llrs': 'llrs'}
ORDER = ('auto', 'off', 'rs', 'baser', 'llrs')


def usb_bus(bus):
    # BMC gadgets (cdc_ether, rndis_host) expose /sys/class/net/<if>/device on subsystem usb.
    return bus == 'usb'


def fec_token(name):
    token = MODES.get(name.lower()) if isinstance(name, str) else None
    if token is None:
        raise ValueError('unknown FEC encoding')
    return token


def fec_state(reply, link_modes):
    # `reply` is a decoded fec-get reply, `link_modes` the ETH_SS_LINK_MODES names by index.
    # No set bit and no auto flag is a driver without FEC control: reported as `none`, which is
    # also what an absent `active` attribute means (the kernel omits it when no mode is active).
    if not isinstance(reply, dict):
        raise ValueError('FEC reply invalid')
    selected = {fec_token(name) for name in reply.get('modes', ())}
    if reply.get('auto'):
        selected.add('auto')
    configured = [token for token in ORDER if token in selected] or ['none']
    index = reply.get('active', 0)
    if isinstance(index, bool) or not isinstance(index, int) or index < 0:
        raise ValueError('FEC active mode invalid')
    if index == 0:
        active = 'none'
    elif index < len(link_modes):
        active = fec_token(link_modes[index])
    else:
        raise ValueError('FEC active mode outside the link-mode string set')
    return {'configured': configured, 'active': active}


def read_fec(eth, dev):
    # Netlink first. Unavailable (no ethtool family or no FEC command in this kernel) falls
    # back to the raw `ethtool --show-fec` output: nothing is parsed from it.
    try:
        reply = eth.get('fec', dev)
        link_modes = eth.strset(dev, eth.ETH_SS_LINK_MODES) if reply.get('active') else []
        return {'structured': True, **fec_state(reply, link_modes), 'source': SOURCE}
    except eth.Unavailable:
        text = eth.raw_text(['--show-fec', dev])
        if len(text) > TEXT_BOUND:
            raise estus_runtime.BoundExceeded('FEC output exceeded bound')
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


def main():
    p = estus_runtime.request()[0]
    policy = estus_runtime.request()[1]
    if not isinstance(p, dict) or set(p) != {'interface'}:
        raise ValueError('unexpected FEC input')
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
    import estus_ethtool as eth
    try:
        state = read_fec(eth, dev)
    except eth.EthtoolError as error:
        print(json.dumps({'estus_error': {'code': failure_code(error)}}))
        sys.exit(1)
    estus_runtime.emit({'interface': dev, 'driver': driver, **state})


if __name__ == '__main__':
    main()
