import datetime
import errno
import json
import os
import re
import sys

import estus_runtime

INTERFACE_PATTERN = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}')
# Result field -> the kernel feature names (ETH_SS_FEATURES) it summarizes.
FEATURE_GROUPS = (
    ('rx_checksumming', ('rx-checksum',)),
    ('tx_checksumming', ('tx-checksum-ipv4', 'tx-checksum-ip-generic', 'tx-checksum-ipv6',
                         'tx-checksum-fcoe-crc', 'tx-checksum-sctp')),
    ('scatter_gather', ('tx-scatter-gather',)),
    ('tcp_segmentation_offload', ('tx-tcp-segmentation', 'tx-tcp-ecn-segmentation',
                                  'tx-tcp-mangleid-segmentation', 'tx-tcp6-segmentation')),
    ('generic_segmentation_offload', ('tx-generic-segmentation',)),
    ('generic_receive_offload', ('rx-gro',)),
    ('large_receive_offload', ('rx-lro',)),
    ('rx_vlan_offload', ('rx-vlan-hw-parse',)),
    ('tx_vlan_offload', ('tx-vlan-hw-insert',)),
    ('receive_hashing', ('rx-hashing',)),
)
SOURCE = 'ethtool netlink features-get'
SOURCE_TEXT = 'ethtool -k raw output, not parsed; the kernel lacks ethtool netlink features'
PROJECTION_BOUND = 24576
TEXT_BOUND = 16384


def feature_values(known, hw, wanted, active, nochange):
    # Each argument is a list of kernel feature names: `known` is every name the kernel reports,
    # the others are the names set in the respective bitset. A group is `on` if any of its
    # features is active, `[fixed]` if none of them can be changed (the device lacks the
    # feature or the kernel never changes it) and `[requested on|off]` if the wanted state
    # differs from the active one. A group with no feature the kernel knows is unavailable.
    known, hw, wanted, active, nochange = (set(item) for item in (known, hw, wanted, active, nochange))
    features = {}
    unavailable = []
    for field, names in FEATURE_GROUPS:
        present = [name for name in names if name in known]
        if not present:
            unavailable.append(field)
            continue
        is_active = any(name in active for name in present)
        is_wanted = any(name in wanted for name in present)
        fixed = all(name not in hw or name in nochange for name in present)
        value = 'on' if is_active else 'off'
        if fixed:
            value += ' [fixed]'
        if is_wanted != is_active:
            value += ' [requested ' + ('on' if is_wanted else 'off') + ']'
        features[field] = value
    return features, unavailable


def truncate_text(text):
    # Whole lines only, so the omitted count is exact.
    lines = text.splitlines(True)
    kept = len(lines)
    size = len(text)
    while size > TEXT_BOUND and kept:
        kept -= 1
        size -= len(lines[kept])
    return ''.join(lines[:kept]), len(lines) - kept


def read_features(eth, interface):
    # Netlink first. Unavailable (no ethtool family or no features command in this kernel)
    # falls back to the raw `ethtool -k` output: nothing is parsed from it.
    observed_at = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
    try:
        reply = eth.get('features', interface)
        sets = {name: list(reply.get(name, ())) for name in ('hw', 'wanted', 'active', 'nochange')}
        # Only `hw` carries the mask (every name the kernel knows); the others list set bits.
        known = next((mask for mask in (getattr(reply.get(name), 'mask', None) for name in ('hw', 'active', 'wanted', 'nochange')) if mask), [])
        features, unavailable = feature_values(known, **sets)
        return {'source': SOURCE, 'observed_at': observed_at, 'structured': True,
                'unavailable': unavailable, 'features': features,
                'truncated': False, 'omitted_records': 0}
    except eth.Unavailable:
        text, omitted = truncate_text(eth.raw_text(['-k', interface], timeout=20))
        return {'source': SOURCE_TEXT, 'observed_at': observed_at, 'structured': False,
                'text': text, 'truncated': omitted > 0, 'omitted_records': omitted}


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
    request = estus_runtime.request()[0]
    interface = request.get('interface')
    if not isinstance(interface, str) or INTERFACE_PATTERN.fullmatch(interface) is None:
        raise ValueError('invalid interface selector')
    if not os.path.isdir('/sys/class/net/' + interface):
        print(json.dumps({'estus_error': {'code': 'target_not_found'}}))
        sys.exit(1)
    import estus_ethtool as eth
    try:
        state = read_features(eth, interface)
    except eth.EthtoolError as error:
        print(json.dumps({'estus_error': {'code': failure_code(error)}}))
        sys.exit(1)
    estus_runtime.emit({'interface': interface, **state}, PROJECTION_BOUND)


if __name__ == '__main__':
    main()
