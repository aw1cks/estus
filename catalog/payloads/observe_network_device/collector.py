import estus_runtime

KEYS = ['driver', 'version', 'firmware_version', 'expansion_rom_version', 'bus_info',
        'supports_statistics', 'supports_test', 'supports_eeprom_access', 'supports_register_dump',
        'supports_priv_flags']
# Text fields of ETHTOOL_GDRVINFO, and the size field each `supports_` flag is derived from.
TEXT_FIELDS = [('driver', 'driver'), ('version', 'version'), ('firmware_version', 'fw-version'),
               ('expansion_rom_version', 'erom-version'), ('bus_info', 'bus-info')]
SIZE_FIELDS = [('supports_statistics', 'n-stats'), ('supports_test', 'testinfo-len'),
               ('supports_eeprom_access', 'eedump-len'), ('supports_register_dump', 'regdump-len'),
               ('supports_priv_flags', 'n-priv-flags')]


def map_drvinfo(info):
    """(values, unavailable) from a drvinfo dict.

    An empty text field is a field the driver does not report. A `supports_`
    flag is true when the driver advertises a non-zero count for it.
    """
    values = {}
    for key, attr in TEXT_FIELDS:
        value = info.get(attr)
        if isinstance(value, str) and value:
            values[key] = value
    for key, attr in SIZE_FIELDS:
        value = info.get(attr)
        if type(value) is int:
            values[key] = value > 0
    return values, [key for key in KEYS if key not in values]


def main():
    import datetime, errno, json, re, socket, sys
    import estus_ethtool as eth

    def fail(code):
        print(json.dumps({'estus_error': {'code': code}}))
        sys.exit(1)

    def check(v):
        if isinstance(v, bool) or v is None: return
        if isinstance(v, int):
            if not 0 <= v <= 9007199254740991: raise ValueError('integer bound')
        elif isinstance(v, str):
            if len(v) > 4096 or any(ord(c) < 32 for c in v): raise ValueError('string bound')
        elif isinstance(v, list):
            if len(v) > 256: raise ValueError('entry bound')
            for x in v: check(x)
        elif isinstance(v, dict):
            if len(v) > 256: raise ValueError('field bound')
            for k, x in v.items(): check(k); check(x)
        else: raise ValueError('type')

    def publish(data, source, unavailable):
        result = dict(source=source, observed_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                      unavailable=unavailable, **data)
        check(result)
        result['truncated'] = False
        result['omitted_records'] = 0
        def nodes(v):
            if isinstance(v, dict): return 1 + sum(nodes(x) for x in v.values())
            if isinstance(v, list): return 1 + sum(nodes(x) for x in v)
            return 1
        while True:
            out = json.dumps(result, separators=(',', ':'))
            if len(out.encode()) <= 4096 and nodes(result) <= 256: break
            # Return a whole-record prefix, never trim strings or unknown metadata.
            if not unavailable: raise ValueError('selected record exceeds projection budget')
            unavailable.pop()
            result['truncated'] = True
            result['omitted_records'] += 1
        print(out)

    interface = estus_runtime.request()[0]
    if not isinstance(interface, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', interface):
        raise ValueError('interface')
    try:
        socket.if_nametoindex(interface)
    except OSError:
        fail('target_not_found')
    # Driver information has no netlink equivalent: the library reads it with
    # the SIOCETHTOOL ioctl.
    supported = True
    try:
        values, unavailable = map_drvinfo(eth.drvinfo(interface))
    except eth.NotFound:
        fail('target_not_found')
    except eth.PermissionDenied:
        fail('permission_denied')
    except eth.Unsupported:
        values, unavailable, supported = {}, list(KEYS), False
    except eth.EthtoolError as exc:
        fail('timeout' if exc.errno == errno.ETIMEDOUT else 'dependency_unavailable')
    publish({'interface': interface, 'structured': True, 'supported': supported, 'values': values},
            'ethtool driver information via SIOCETHTOOL; non-atomic', unavailable)


if __name__ == "__main__":
    main()
