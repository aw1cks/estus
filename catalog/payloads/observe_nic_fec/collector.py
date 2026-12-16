import json
import os
import re
import sys
import estus_runtime


SOURCE = 'ethtool --show-fec; driver-reported configuration and active encoding, not wire-level proof'


class Unsupported(Exception):
    """The driver or device answered that it has no FEC capability."""


def fec_output(result):
    # ethtool exits 1 with `netlink error: Operation not supported` (and `[ ]` on stdout
    # with --json) for tg3, igb, in-tree sfc and USB gadgets: a capability answer, not a failure.
    if result['timed_out']:
        raise TimeoutError('subprocess deadline exceeded')
    if result['returncode'] != 0:
        if 'not supported' in result['stderr'].lower():
            raise Unsupported('FEC not supported by driver')
        raise estus_runtime.CommandFailed(
            'subprocess failed with exit ' + str(result['returncode']) + ': ' + result['stderr'].strip()[:1024])
    return result['stdout']


def usb_bus(bus):
    # BMC gadgets (cdc_ether, rndis_host) expose /sys/class/net/<if>/device on subsystem usb.
    return bus == 'usb'


def parse_fec(text):
    if not isinstance(text, str) or len(text) > 65536 or len(text.encode('utf8')) > 65536:
        raise ValueError('FEC output exceeded bound')
    labels = {
        'Supported/Configured FEC encodings': 'configured',
        'Active FEC encoding': 'active',
    }
    # Reported tokens are mixed case (BaseR); `--set-fec` takes lowercase.
    modes = {'None': 'none', 'Off': 'off', 'Auto': 'auto', 'RS': 'rs', 'BaseR': 'baser', 'LLRS': 'llrs'}
    result = {}
    for line in text.splitlines():
        label, sep, value = line.strip().partition(':')
        if not sep or label not in labels:
            continue
        field = labels[label]
        if field in result:
            raise ValueError('duplicate FEC field')
        tokens = value.split()
        if not tokens or any(token not in modes for token in tokens):
            raise ValueError('missing or unknown FEC encoding')
        selected = [modes[token] for token in tokens]
        if len(set(selected)) != len(selected):
            raise ValueError('duplicate FEC encoding')
        if field == 'active':
            if len(selected) != 1:
                raise ValueError('ambiguous active FEC encoding')
            result[field] = selected[0]
        else:
            result[field] = selected
    if set(result) != {'configured', 'active'}:
        raise ValueError('selected driver FEC capability unavailable')
    return result


def run(args):
    return fec_output(estus_runtime.run_bounded(
        [os.environ['ESTUS_EXEC_ETHTOOL']] + args, timeout=6, max_bytes=65536, accepted=None))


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
    try:
        state = parse_fec(run(['--show-fec', dev]))
    except Unsupported:
        print(json.dumps({'estus_error': {'code': 'unsupported_platform'}}))
        sys.exit(1)
    result = {'interface': dev, 'driver': driver, **state, 'source': SOURCE}
    raw = json.dumps(result, separators=(',', ':'), allow_nan=False)
    if len(raw.encode('utf8')) > 4096:
        raise ValueError('projection bound exceeded')
    print(raw)


if __name__ == '__main__':
    main()
