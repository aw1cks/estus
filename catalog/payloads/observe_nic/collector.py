import estus_runtime

BUDGET = 4096
MAX_NODES = 256
UNKNOWN_SPEED = 0xFFFFFFFF
DUPLEX = {0: 'half', 1: 'full'}
PORTS = {0: 'twisted-pair', 1: 'aui', 2: 'mii', 3: 'fibre', 4: 'bnc', 5: 'direct-attach', 0xEF: 'none', 0xFF: 'other'}
# Result key -> ethtool netlink attribute, per aspect. Netlink has no maximum for
# the RX buffer length or the CQE size, so those two have no `maximum_` field.
FIELDS = {
    'channels': [
        ('maximum_rx', 'rx-max'), ('maximum_tx', 'tx-max'), ('maximum_other', 'other-max'),
        ('maximum_combined', 'combined-max'), ('current_rx', 'rx-count'), ('current_tx', 'tx-count'),
        ('current_other', 'other-count'), ('current_combined', 'combined-count'),
    ],
    'coalesce': [
        ('rx_usecs', 'rx-usecs'), ('rx_frames', 'rx-max-frames'), ('rx_usecs_irq', 'rx-usecs-irq'),
        ('rx_frames_irq', 'rx-max-frames-irq'), ('tx_usecs', 'tx-usecs'), ('tx_frames', 'tx-max-frames'),
        ('tx_usecs_irq', 'tx-usecs-irq'), ('tx_frames_irq', 'tx-max-frames-irq'),
        ('stats_block_usecs', 'stats-block-usecs'), ('pkt_rate_low', 'pkt-rate-low'),
        ('rx_usecs_low', 'rx-usecs-low'), ('rx_frames_low', 'rx-max-frames-low'),
        ('tx_usecs_low', 'tx-usecs-low'), ('tx_frames_low', 'tx-max-frames-low'),
        ('pkt_rate_high', 'pkt-rate-high'), ('rx_usecs_high', 'rx-usecs-high'),
        ('rx_frames_high', 'rx-max-frames-high'), ('tx_usecs_high', 'tx-usecs-high'),
        ('tx_frames_high', 'tx-max-frames-high'), ('sample_interval', 'rate-sample-interval'),
    ],
    'link': [
        ('speed', None), ('duplex', None), ('auto_negotiation', None), ('port', None), ('link_detected', None),
    ],
    'rings': [
        ('maximum_rx', 'rx-max'), ('maximum_rx_mini', 'rx-mini-max'), ('maximum_rx_jumbo', 'rx-jumbo-max'),
        ('maximum_tx', 'tx-max'), ('current_rx', 'rx'), ('current_rx_mini', 'rx-mini'),
        ('current_rx_jumbo', 'rx-jumbo'), ('current_tx', 'tx'), ('current_rx_buf_len', 'rx-buf-len'),
        ('current_cqe_size', 'cqe-size'),
    ],
}
# Netlink requests per aspect; the first operation is the one that defines the aspect.
OPS = {
    'channels': ('channels',),
    'coalesce': ('coalesce',),
    'link': ('linkmodes', 'linkinfo', 'linkstate'),
    'rings': ('rings',),
}
# `ethtool` arguments (before the interface) for the raw-text fallback.
TEXT_ARGS = {'channels': ['-l'], 'coalesce': ['-c'], 'link': [], 'rings': ['-g']}


def link_values(replies):
    """Link fields from decoded linkmodes, linkinfo and linkstate replies."""
    modes = replies.get('linkmodes') or {}
    info = replies.get('linkinfo') or {}
    state = replies.get('linkstate') or {}
    values = {}
    speed = modes.get('speed')
    # ethtool prints `Unknown!` for 0 and for SPEED_UNKNOWN: some drivers (out-of-tree sfc)
    # report 0 rather than 0xFFFFFFFF while the link is down.
    if type(speed) is int and speed not in (0, UNKNOWN_SPEED):
        values['speed'] = speed
    if type(modes.get('duplex')) is int and modes['duplex'] in DUPLEX:
        values['duplex'] = DUPLEX[modes['duplex']]
    if type(modes.get('autoneg')) is int:
        values['auto_negotiation'] = modes['autoneg'] != 0
    if type(info.get('port')) is int:
        values['port'] = PORTS.get(info['port'], 'port%d' % info['port'])
    if type(state.get('link')) is int:
        values['link_detected'] = state['link'] != 0
    return values


def map_values(aspect, replies):
    """(values, unavailable) for one aspect from its decoded netlink replies.

    `replies` maps an operation name to its decoded reply; an operation the
    driver does not support is absent. Attributes the driver did not report
    are left out of `values` and named in `unavailable`.
    """
    if aspect == 'link':
        values = link_values(replies)
    else:
        reply = replies.get(OPS[aspect][0]) or {}
        values = {}
        for key, attr in FIELDS[aspect]:
            value = reply.get(attr)
            if type(value) is int:
                values[key] = value
    return values, [key for key, _ in FIELDS[aspect] if key not in values]


def fit_text(base, text, budget=BUDGET):
    """`base` plus `text` as a whole-line prefix that fits `budget` encoded bytes.

    `truncated` and `omitted_records` (lines left out) describe what was cut.
    """
    import json
    lines = text.splitlines()
    keep = 0
    size = 0
    for line in lines:
        size += len(line.encode('utf-8', 'replace')) + 1
        if size > budget:
            break
        keep += 1
    result = dict(base, text='', truncated=False, omitted_records=0)
    while True:
        result['text'] = '\n'.join(lines[:keep])
        result['truncated'] = keep < len(lines)
        result['omitted_records'] = len(lines) - keep
        if len(json.dumps(result, separators=(',', ':')).encode()) <= budget:
            return result
        if keep == 0:
            raise ValueError('selected record exceeds projection budget')
        keep -= 1


def main():
    import datetime, errno, json, re, socket, sys
    import estus_ethtool as eth

    def fail(code):
        print(json.dumps({'estus_error': {'code': code}}))
        sys.exit(1)

    def failure(exc):
        if isinstance(exc, eth.NotFound):
            fail('target_not_found')
        if isinstance(exc, eth.PermissionDenied):
            fail('permission_denied')
        fail('timeout' if exc.errno == errno.ETIMEDOUT else 'dependency_unavailable')

    def check(v):
        if isinstance(v, bool) or v is None:
            return
        if isinstance(v, int):
            if not 0 <= v <= 9007199254740991:
                raise ValueError('integer bound')
        elif isinstance(v, str):
            if len(v) > 4096 or any(ord(c) < 32 for c in v):
                raise ValueError('string bound')
        elif isinstance(v, list):
            if len(v) > 256:
                raise ValueError('entry bound')
            for x in v:
                check(x)
        elif isinstance(v, dict):
            if len(v) > 256:
                raise ValueError('field bound')
            for k, x in v.items():
                check(k)
                check(x)
        else:
            raise ValueError('type')

    def nodes(v):
        if isinstance(v, dict):
            return 1 + sum(nodes(x) for x in v.values())
        if isinstance(v, list):
            return 1 + sum(nodes(x) for x in v)
        return 1

    def publish(data, source, unavailable):
        result = dict(source=source, observed_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                      unavailable=unavailable, **data)
        check(result)
        result['truncated'] = False
        result['omitted_records'] = 0
        while True:
            out = json.dumps(result, separators=(',', ':'))
            if len(out.encode()) <= BUDGET and nodes(result) <= MAX_NODES:
                break
            # Return a whole-record prefix, never trim strings or unknown metadata.
            if not unavailable:
                raise ValueError('selected record exceeds projection budget')
            unavailable.pop()
            result['truncated'] = True
            result['omitted_records'] += 1
        print(out)

    request = estus_runtime.request()[0]
    interface = request.get('interface')
    aspect = request.get('aspect')
    if aspect not in FIELDS:
        raise ValueError('unsupported NIC aspect')
    if not isinstance(interface, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', interface):
        raise ValueError('interface')
    try:
        socket.if_nametoindex(interface)
    except OSError:
        fail('target_not_found')

    replies = {}
    try:
        for op in OPS[aspect]:
            try:
                replies[op] = eth.get(op, interface)
            except eth.Unsupported:
                pass
    except eth.Unavailable:
        # The kernel has no ethtool netlink: hand back the utility's own output.
        replies = None
    except eth.EthtoolError as exc:
        failure(exc)

    keys = [key for key, _ in FIELDS[aspect]]
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    if replies is None:
        try:
            text = eth.raw_text(TEXT_ARGS[aspect] + [interface])
        except eth.Unsupported:
            publish({'interface': interface, 'aspect': aspect, 'structured': False,
                     aspect: {'supported': False, 'values': {}}},
                    'ethtool text fallback; the kernel has no ethtool netlink', list(keys))
            return
        except eth.EthtoolError as exc:
            failure(exc)
        base = {'source': 'ethtool text fallback, unparsed; the kernel has no ethtool netlink',
                'observed_at': now, 'unavailable': [], 'interface': interface, 'aspect': aspect,
                'structured': False}
        print(json.dumps(fit_text(base, text), separators=(',', ':')))
        return
    values, unavailable = map_values(aspect, replies)
    publish({'interface': interface, 'aspect': aspect, 'structured': True,
             aspect: {'supported': bool(replies), 'values': values}},
            'ethtool netlink; non-atomic', unavailable)


if __name__ == "__main__":
    main()
