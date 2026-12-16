import estus_runtime

MAX_TABLE = 65536
BUDGET = 4096
ETH_SS_RSS_HASH_FUNCS = 5
# The kernel's rss_hash_func_strings (uapi order), for when the string set cannot be read.
HASH_FUNCS = ['toeplitz', 'xor', 'crc32']


def table_from(reply):
    """The RSS indirection table (queue per slot) from a decoded rss reply."""
    table = reply.get('indir') or []
    if not isinstance(table, list) or len(table) > MAX_TABLE:
        raise ValueError('RSS table bound')
    for queue in table:
        if type(queue) is not int or not 0 <= queue <= 65535:
            raise ValueError('queue bound')
    return list(table)


def functions_from(reply, names):
    """Hash functions as {name, enabled}; bit N of `hfunc` is string N of the set."""
    hfunc = reply.get('hfunc')
    if hfunc is None:
        return []
    if type(hfunc) is not int or not 0 <= hfunc < 1 << 32:
        raise ValueError('hash function bound')
    count = max(len(names), hfunc.bit_length())
    if count > 32:
        raise ValueError('hash function bound')
    result = []
    for index in range(count):
        name = names[index] if index < len(names) and names[index] else 'hfunc%d' % index
        result.append({'name': name, 'enabled': bool(hfunc >> index & 1)})
    return result


def redact_key(text):
    """Drop the RSS hash key (a secret) from `ethtool -x` text: the header line and its hex lines."""
    import re
    lines = []
    in_key = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith('RSS hash key:'):
            in_key = True
            continue
        if in_key and re.fullmatch(r'[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2})*:?', stripped):
            continue
        in_key = False
        lines.append(line)
    return '\n'.join(lines)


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


def page_rss(base, table, offset, budget=4096, max_nodes=256):
    """Complete summary plus one page of the indirection table starting at offset.

    indirection_size and queue_entries (slots per queue, indexed by queue) always
    cover the whole table; indirection holds as many entries from offset as fit,
    and next_offset is present while entries remain.
    """
    import json
    if type(offset) is not int or not 0 <= offset < MAX_TABLE:
        raise ValueError('offset out of bounds')
    queues = [0] * (max(table) + 1 if table else 0)
    for queue in table:
        queues[queue] += 1
    page = dict(base, indirection_size=len(table), queue_entries=queues, offset=offset,
                indirection=[], truncated=False, omitted_records=0)
    def fits():
        def nodes(v):
            if isinstance(v, dict): return 1 + sum(nodes(x) for x in v.values())
            if isinstance(v, list): return 1 + sum(nodes(x) for x in v)
            return 1
        # Leave room for next_offset and the final truncated/omitted values.
        return len(json.dumps(page, separators=(',', ':')).encode()) <= budget - 64 and nodes(page) < max_nodes
    if not fits(): raise ValueError('RSS summary exceeds projection budget')
    for queue in table[offset:]:
        page['indirection'].append(queue)
        if not fits():
            page['indirection'].pop()
            break
    end = offset + len(page['indirection'])
    if end < len(table):
        page['next_offset'] = end
    page['truncated'] = len(page['indirection']) < len(table)
    page['omitted_records'] = len(table) - len(page['indirection'])
    return page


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
        if isinstance(v, bool) or v is None: return
        if isinstance(v, int):
            if not 0 <= v <= 9007199254740991: raise ValueError('integer bound')
        elif isinstance(v, str):
            if len(v) > 4096 or any(ord(c) < 32 for c in v): raise ValueError('string bound')
        elif isinstance(v, list):
            if len(v) > MAX_TABLE: raise ValueError('entry bound')
            for x in v: check(x)
        elif isinstance(v, dict):
            if len(v) > 256: raise ValueError('field bound')
            for k, x in v.items(): check(k); check(x)
        else: raise ValueError('type')

    interface, offset = estus_runtime.request()
    if not isinstance(interface, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', interface):
        raise ValueError('interface')
    try:
        socket.if_nametoindex(interface)
    except OSError:
        fail('target_not_found')
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    supported = True
    reply = {}
    names = []
    source = 'ethtool netlink rss; hash key deliberately excluded'

    def legacy_reply():
        # Kernels without netlink rss-get (RHEL 9's 5.14): ETHTOOL_GRSSH, minus the key. The
        # kernel leaves hfunc out of the netlink reply when it is zero; do the same.
        try:
            found = eth.rxfh_get(interface)
        except eth.EthtoolError as exc:
            if type(exc) is eth.EthtoolError and exc.errno != errno.ETIMEDOUT:
                raise eth.Unavailable(str(exc), exc.errno)
            raise
        return {key: value for key, value in found.items() if key != 'hkey' and (key != 'hfunc' or value)}

    try:
        if eth.supports('rss-get'):
            reply = eth.get('rss', interface) or {}
        else:
            source = 'ethtool ioctl ETHTOOL_GRSSH; hash key deliberately excluded'
            reply = legacy_reply()
        try:
            names = eth.strset(interface, ETH_SS_RSS_HASH_FUNCS)
        except eth.EthtoolError:
            names = list(HASH_FUNCS)
    except eth.Unsupported:
        supported = False
    except eth.Unavailable:
        # Neither netlink nor the ioctl gave structured RSS: hand back the utility's own output.
        try:
            text = redact_key(eth.raw_text(['-x', interface]))
        except eth.Unsupported:
            text = None
        except eth.EthtoolError as exc:
            failure(exc)
        base = {'source': 'ethtool -x text fallback, unparsed, hash key removed; no structured RSS access to the kernel',
                'observed_at': now, 'unavailable': [], 'interface': interface, 'supported': text is not None,
                'structured': False}
        print(json.dumps(fit_text(base, text or ''), separators=(',', ':')))
        return
    except eth.EthtoolError as exc:
        failure(exc)
    table = table_from(reply)
    functions = functions_from(reply, names)
    unavailable = []
    if not table: unavailable.append('indirection')
    if not functions: unavailable.append('hash_functions')
    base = {'source': source,
            'observed_at': now, 'unavailable': unavailable, 'interface': interface,
            'supported': supported, 'structured': True, 'hash_functions': functions}
    check(base); check(table)
    print(json.dumps(page_rss(base, table, offset), separators=(',', ':')))


if __name__ == "__main__":
    main()
