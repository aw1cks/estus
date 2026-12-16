import os
import re
import sys
import json
import estus_runtime


class Unsupported(Exception):
    """The driver or device answered that it has no EEE capability."""


def eee_output(result):
    # ethtool 6.2 has no --json --show-eee, so the text form is the only portable one.
    # Unsupported drivers exit 1 with `netlink error: Operation not supported`.
    if result['timed_out']:
        raise TimeoutError('subprocess deadline exceeded')
    if result['returncode'] != 0:
        if 'not supported' in result['stderr'].lower():
            raise Unsupported('EEE not supported by driver')
        raise estus_runtime.CommandFailed(
            'subprocess failed with exit ' + str(result['returncode']) + ': ' + result['stderr'].strip()[:1024])
    return result['stdout']


def usb_bus(bus):
    # BMC gadgets (cdc_ether, rndis_host) expose /sys/class/net/<if>/device on subsystem usb.
    return bus == 'usb'


# `ethtool --show-eee` text: status is configuration/negotiation; `Tx LPI: disabled` means no
# timer is reported (never zero); link mode lists wrap onto indented lines; `Not reported`
# is an empty list (i40e reports no supported modes at all).
def parse_eee(text, interface):
    if not isinstance(text, str) or len(text) > 65536 or len(text.encode('utf8')) > 65536:
        raise ValueError('EEE output exceeded bound')
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines or lines[0].strip() != 'EEE settings for ' + interface + ':':
        raise ValueError('EEE interface mismatch')
    labels = {
        'EEE status': 'status',
        'Tx LPI': 'tx_lpi',
        'Supported EEE link modes': 'supported_modes',
        'Advertised EEE link modes': 'advertised_modes',
        'Link partner advertised EEE link modes': 'peer_modes',
    }
    raw = {}
    current = None
    for line in lines[1:]:
        label, sep, value = line.strip().partition(':')
        if sep and label in labels:
            current = labels[label]
            if current in raw:
                raise ValueError('duplicate EEE field')
            raw[current] = [value.strip()]
        elif current is not None and current.endswith('modes') and not sep:
            raw[current].append(line.strip())
        else:
            raise ValueError('unknown EEE line')
    if set(raw) != set(labels.values()):
        raise ValueError('EEE fields unavailable')
    status = raw['status'][0]
    if status == 'not supported':
        raise Unsupported('EEE not supported by driver')
    states = {'disabled': (False, False), 'enabled - inactive': (True, False), 'enabled - active': (True, True)}
    if len(raw['status']) != 1 or status not in states:
        raise ValueError('EEE status unknown')
    enabled, active = states[status]
    result = {'enabled': enabled, 'active': active}
    lpi = raw['tx_lpi']
    match = re.fullmatch(r'([0-9]{1,10}) \(us\)', lpi[0]) if len(lpi) == 1 else None
    if len(lpi) == 1 and lpi[0] == 'disabled':
        result['tx_lpi_enabled'] = False
    elif match and int(match.group(1)) <= 4294967295:
        result['tx_lpi_enabled'] = True
        result['tx_lpi_timer_us'] = int(match.group(1))
    else:
        raise ValueError('EEE timer invalid')
    for field in ('supported_modes', 'advertised_modes', 'peer_modes'):
        tokens = ' '.join(raw[field]).split()
        modes = [] if tokens == ['Not', 'reported'] else tokens
        if len(modes) > 16:
            raise ValueError('EEE mode array invalid')
        if any(not re.fullmatch(r'[A-Za-z0-9_/.+-]{1,64}', mode) for mode in modes):
            raise ValueError('EEE mode invalid')
        if len(set(modes)) != len(modes):
            raise ValueError('duplicate EEE mode')
        result[field] = modes
    if not set(result['advertised_modes']) <= set(result['supported_modes']):
        raise ValueError('EEE advertised modes outside supported modes')
    return result


def run(args):
    return eee_output(estus_runtime.run_bounded(
        [os.environ['ESTUS_EXEC_ETHTOOL']] + args, timeout=6, max_bytes=65536, accepted=None))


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


def unsupported_exit():
    print(json.dumps({'estus_error': {'code': 'unsupported_platform'}}))
    sys.exit(1)


def main():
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

    def observe():
        return parse_eee(run(['--show-eee', dev]), dev)

    def matches(state):
        # Disabled EEE reports no Tx LPI timer and no advertised modes: neither is required.
        if not enabled:
            return state['enabled'] is False
        return (state['enabled'] is True and state['tx_lpi_enabled'] is True
                and state.get('tx_lpi_timer_us') == timer)

    try:
        before = observe()
    except Unsupported:
        unsupported_exit()
    changed = not matches(before)
    if changed:
        # One attempt only: failures may have partial effects. Never replay or roll back.
        estus_runtime.mutation_started()
        if enabled:
            run(['--set-eee', dev, 'eee', 'on', 'tx-lpi', 'on', 'tx-timer', str(timer)])
        else:
            run(['--set-eee', dev, 'eee', 'off'])
        after = observe()
        if not matches(after):
            raise ValueError('EEE mutation readback mismatch; partial effects possible, no automatic recovery')
    else:
        after = before
    estus_runtime.receipt({'interface': dev, 'driver': driver, 'scope': scope,
          'before': before, 'after': after, 'changed': changed,
          'verified': True, 'persistence': 'runtime_only'})


if __name__ == '__main__':
    main()
