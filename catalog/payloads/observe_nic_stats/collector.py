import estus_runtime

MAX_COUNTERS = 256
MAX_VALUE = 9007199254740991


def select_counters(stats, filter_text=''):
    """(counters, skipped) from a driver_stats mapping, filtered by a case-insensitive substring.

    A counter whose name is empty, over 128 characters or holds a control
    character, or whose value exceeds 2**53-1 (the projection's integer
    bound), cannot be reported faithfully; `skipped` counts those.
    """
    needle = filter_text.lower()
    counters = []
    skipped = 0
    for name, value in stats.items():
        if needle and needle not in name.lower():
            continue
        if not name or len(name) > 128 or any(ord(c) < 32 for c in name) or not 0 <= value <= MAX_VALUE:
            skipped += 1
            continue
        counters.append({'name': name, 'value': value})
    return counters, skipped


def main():
    import datetime, errno, json, re, socket, sys
    import estus_ethtool as eth
    unavailable = []

    def fail(code):
        print(json.dumps({'estus_error': {'code': code}}))
        sys.exit(1)

    def publish(data, source):
        result = dict(
            source=source,
            observed_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            unavailable=unavailable,
            **data
        )
        counters = result['counters']
        truncated = bool(result.get('truncated'))
        omitted = int(result.get('omitted_records', 0))
        total = int(result.get('total_counters', len(counters)))

        def nodes(v):
            if isinstance(v, dict):
                return 1 + sum(nodes(x) for x in v.values())
            if isinstance(v, list):
                return 1 + sum(nodes(x) for x in v)
            return 1

        while True:
            result['truncated'] = truncated
            result['omitted_records'] = omitted
            result['total_counters'] = total
            out = json.dumps(result, separators=(',', ':'), ensure_ascii=True, allow_nan=False)
            if len(out.encode()) <= 16384 and nodes(result) <= 1024:
                break
            # Return a whole-record prefix, never trim strings or unknown metadata.
            if not counters:
                raise ValueError('selected record exceeds projection budget')
            counters.pop()
            truncated = True
            omitted += 1
        print(out)

    interface = estus_runtime.request()[0]
    if not isinstance(interface, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', interface):
        raise ValueError('interface')
    filter_text = ''
    if len(estus_runtime.request()) > 1:
        filter_text = estus_runtime.request()[1] or ''
    if not isinstance(filter_text, str) or len(filter_text) > 64 or '\x00' in filter_text:
        raise ValueError('filter')
    try:
        socket.if_nametoindex(interface)
    except OSError:
        fail('target_not_found')
    # Driver statistics have no netlink equivalent: the library reads them with
    # the SIOCETHTOOL ioctl.
    supported = True
    try:
        stats = eth.driver_stats(interface)
    except eth.NotFound:
        fail('target_not_found')
    except eth.PermissionDenied:
        fail('permission_denied')
    except eth.Unsupported:
        stats = {}
        supported = False
    except eth.EthtoolError as exc:
        fail('timeout' if exc.errno == errno.ETIMEDOUT else 'dependency_unavailable')
    if not stats:
        supported = False
    if not supported:
        unavailable.append('driver_statistics')
    counters, skipped = select_counters(stats, filter_text)
    if skipped:
        unavailable.append('counters_not_representable')
    total_counters = len(counters)
    truncated = False
    omitted_records = 0
    if total_counters > MAX_COUNTERS:
        counters = counters[:MAX_COUNTERS]
        truncated = True
        omitted_records = total_counters - len(counters)
    publish(
        {
            'interface': interface,
            'structured': True,
            'supported': supported,
            'counters': counters,
            'total_counters': total_counters,
            'truncated': truncated,
            'omitted_records': omitted_records,
        },
        'ethtool driver statistics via SIOCETHTOOL; cumulative counters, not rates',
    )


if __name__ == "__main__":
    main()
