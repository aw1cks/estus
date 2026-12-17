import os
import re
import sys
import json
import estus_runtime


def usb_bus(bus):
    # BMC gadgets (cdc_ether, rndis_host) expose /sys/class/net/<if>/device on subsystem usb.
    return bus == 'usb'


def failure_code(error):
    # Closed estus_error code for a failed ethtool netlink request.
    import errno
    names = [cls.__name__ for cls in type(error).__mro__]
    if 'Unavailable' in names or 'Unsupported' in names:
        return 'unsupported_platform'
    if 'PermissionDenied' in names:
        return 'permission_denied'
    if 'NotFound' in names:
        return 'target_not_found'
    if getattr(error, 'errno', None) == errno.ETIMEDOUT:
        return 'timeout'
    return 'dependency_unavailable'


def flag(reply, key):
    value = reply.get(key, 0)
    if type(value) is not int or value not in (0, 1):
        raise ValueError('invalid EEE flag ' + key)
    return value == 1


def mode_list(names):
    modes = list(names)
    if len(modes) > 16:
        raise ValueError('EEE mode array invalid')
    if any(not isinstance(mode, str) or not re.fullmatch(r'[A-Za-z0-9_/.+-]{1,64}', mode) for mode in modes):
        raise ValueError('EEE mode invalid')
    if len(set(modes)) != len(modes):
        raise ValueError('duplicate EEE mode')
    return modes


# A decoded `eee-get` reply. `modes-ours` has the supported modes in its mask and the
# advertised ones set; `modes-peer` lists what the link partner advertises. The timer
# is reported only while Tx LPI is enabled (never as zero otherwise).
def eee_state(reply):
    if not isinstance(reply, dict) or 'enabled' not in reply:
        raise ValueError('EEE fields unavailable')
    result = {'enabled': flag(reply, 'enabled'), 'active': flag(reply, 'active')}
    result['tx_lpi_enabled'] = flag(reply, 'tx-lpi-enabled')
    if result['tx_lpi_enabled']:
        timer = reply.get('tx-lpi-timer')
        if type(timer) is not int or not 0 <= timer <= 4294967295:
            raise ValueError('EEE timer invalid')
        result['tx_lpi_timer_us'] = timer
    ours = reply.get('modes-ours', [])
    advertised = mode_list(ours)
    mask = getattr(ours, 'mask', None)
    supported = advertised if mask is None else mode_list(mask)
    if not set(advertised) <= set(supported):
        raise ValueError('EEE advertised modes outside supported modes')
    result['supported_modes'] = supported
    result['advertised_modes'] = advertised
    result['peer_modes'] = mode_list(reply.get('modes-peer', []))
    return result


def current_timer(reply):
    # The kernel's Tx LPI timer whether or not Tx LPI is on (eee_state hides it then).
    value = reply.get('tx-lpi-timer')
    return value if type(value) is int else None


def eee_request(enabled, timer, current):
    # Only the attributes this call changes: some drivers (igb) reject any tx-lpi
    # attribute with EINVAL, even one that restates the current value. Disabling
    # touches `enabled` alone. Enabling adds Tx LPI on and the timer only when the
    # requested timer differs from the current one; keeping the request independent
    # of `tx_lpi_enabled` ensures enabling is idempotent on drivers (such as i40e)
    # that leave Tx LPI off when EEE is enabled with timer 0.
    if not enabled:
        return {'enabled': 0}
    request = {'enabled': 1}
    if timer != current:
        request['tx-lpi-enabled'] = 1
        request['tx-lpi-timer'] = timer
    return request


def eee_matches(state, request):
    # What the request asked for: the enabled state always, Tx LPI and the timer only
    # when the request carried them. Disabled EEE needs no timer or mode.
    if state['enabled'] is not bool(request['enabled']):
        return False
    if 'tx-lpi-timer' in request:
        return state['tx_lpi_enabled'] is True and state.get('tx_lpi_timer_us') == request['tx-lpi-timer']
    return True


def change(eth, dev, enabled, timer):
    # Netlink read, set, readback. Nothing is asked of the driver before the first
    # read succeeds, so an unavailable or unsupported family refuses unchanged.
    reply = eth.get('eee', dev)
    before = eee_state(reply)
    request = eee_request(enabled, timer, current_timer(reply))
    changed = not eee_matches(before, request)
    if not changed:
        return before, before, False
    # One attempt only: failures may have partial effects. Never replay or roll back.
    estus_runtime.mutation_started()
    eth.set('eee', dev, request)
    after = eee_state(eth.get('eee', dev))
    if not eee_matches(after, request):
        raise ValueError('EEE mutation readback mismatch; partial effects possible, no automatic recovery')
    return before, after, True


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
    import estus_ethtool as eth

    p = estus_runtime.request()[0]
    policy = estus_runtime.request()[1]
    if policy.get('allow_runtime_tuning') is not True or os.geteuid() != 0:
        raise ValueError('fixed privileged operator runtime tuning policy required')
    if not isinstance(p, dict) or set(p) != {'interface', 'enabled', 'tx_lpi_timer_us'}:
        raise ValueError('closed EEE input required')
    enabled, timer = p['enabled'], p['tx_lpi_timer_us']
    if type(enabled) is not bool or type(timer) is not int or not 0 <= timer <= 1000000:
        raise ValueError('EEE configuration outside reviewed bounds')
    dev, driver, scope = identity(p, policy)
    try:
        before, after, changed = change(eth, dev, enabled, timer)
    except eth.EthtoolError as error:
        print(json.dumps({'estus_error': {'code': failure_code(error)}}))
        sys.exit(1)
    estus_runtime.receipt({'interface': dev, 'driver': driver, 'scope': scope, 'structured': True,
          'before': before, 'after': after, 'changed': changed,
          'verified': True, 'persistence': 'runtime_only'})


if __name__ == '__main__':
    main()
