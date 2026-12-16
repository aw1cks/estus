import estus_runtime

AXES = ('rx', 'tx', 'other', 'combined')
LABELS = {'RX': 'rx', 'TX': 'tx', 'Other': 'other', 'Combined': 'combined'}
SECTIONS = {'Pre-set maximums:': 'maximum', 'Current hardware settings:': 'current'}


def usb_bus(bus):
    # BMC gadgets (cdc_ether, rndis_host) expose /sys/class/net/<if>/device on subsystem usb.
    return bus == 'usb'


def parse_channels(text):
    # Five real geometries: Combined only (mlx5), Combined+Other (igb, i40e, sfc), all four
    # (ice), RX/TX/Combined (bnxt_en) and RX/TX only (tg3). An axis a driver lacks reads `n/a`.
    if not isinstance(text, str) or len(text) > 65536 or len(text.encode('utf8')) > 65536:
        raise ValueError('channel output exceeded bound')
    import re
    result = {'maximum': {}, 'current': {}}
    section = None
    for line in text.splitlines():
        line = line.strip()
        if line in SECTIONS:
            section = SECTIONS[line]
            continue
        label, sep, value = line.partition(':')
        if not sep or label not in LABELS or section is None:
            continue
        axis = LABELS[label]
        if axis in result[section]:
            raise ValueError('duplicate channel field')
        value = value.strip()
        if value == 'n/a':
            result[section][axis] = None
        elif re.fullmatch(r'[0-9]{1,7}', value) and int(value) <= 1048576:
            result[section][axis] = int(value)
        else:
            raise ValueError('invalid numeric driver field')
    if any(set(result[section]) != set(AXES) for section in result):
        raise ValueError('selected driver capability unavailable')
    if any((result['maximum'][axis] is None) != (result['current'][axis] is None) for axis in AXES):
        raise ValueError('inconsistent channel capability')
    if all(result['current'][axis] is None for axis in AXES):
        raise ValueError('selected driver capability unavailable')
    return result


def plan_channels(parsed, requested):
    # Only axes the driver reports numerically may be set, and never above its maximum.
    if not requested:
        raise ValueError('at least one channel axis required')
    for axis, value in requested.items():
        if axis not in AXES or type(value) is not int or not 0 <= value <= 1048576:
            raise ValueError('channel count outside reviewed range')
        if parsed['current'][axis] is None:
            raise ValueError('channel axis not supported by driver')
        if value > parsed['maximum'][axis]:
            raise ValueError('channel count exceeds driver maximum')
    return [part for axis in AXES if axis in requested for part in (axis, str(requested[axis]))]


def main():
    import os, re
    p=estus_runtime.request()[0]; policy=estus_runtime.request()[1]
    def run(args):
        return estus_runtime.run_bounded(
            [os.environ['ESTUS_EXEC_ETHTOOL']] + args, timeout=6, max_bytes=65536)['stdout']
    dev=p['interface']
    if (policy['interface'] != '*' and dev != policy['interface']) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', dev): raise ValueError('interface outside operator policy')
    with open('/sys/class/net/'+dev+'/address') as f: mac=f.read(64).strip()
    if policy['mac'] != '*' and mac != policy['mac']: raise ValueError('interface identity mismatch')
    if usb_bus(os.path.basename(os.path.realpath('/sys/class/net/'+dev+'/device/subsystem'))): raise ValueError('USB gadget interface is not a physical NIC')
    identity=run(['-i',dev])
    if policy['driver'] != '*' and not re.search(r'^driver: ' + re.escape(policy['driver']) + r'$', identity, re.M): raise ValueError('driver outside reviewed policy')
    if os.geteuid()!=0 or policy.get('allow_runtime_tuning') is not True: raise ValueError('privileged operator runtime tuning policy required')
    if not isinstance(p, dict) or not set(p) <= {'interface','rx','tx','other','combined'}: raise ValueError('closed channel input required')
    requested={axis:p[axis] for axis in AXES if p.get(axis) is not None}
    def observe():
        return parse_channels(run(['-l',dev]))
    before=observe()
    arguments=plan_channels(before, requested)
    expected=dict(before['current']); expected.update(requested)
    def report(state):
        return {axis:value for axis,value in state.items() if value is not None}
    estus_runtime.mutation_started()
    run(['-L',dev]+arguments)
    after=observe()
    if after['current']!=expected: raise ValueError('NIC mutation readback mismatch; partial effects possible, no automatic recovery')
    estus_runtime.receipt({'interface':dev,'before':report(before['current']),'after':report(after['current']),'changed':before['current']!=after['current'],'verified':True,'persistence':'runtime_only'})


if __name__ == "__main__":
    main()
