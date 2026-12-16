import estus_runtime

PAGE_BOUND = 16384
MAX_NODES = 4096
MAX_ROWS = 2048
MAX_ENTRIES = 4096
MAX_LIMIT = 256


def page_entries(aspect, name, entries, offset, limit, scope, budget=PAGE_BOUND, max_nodes=MAX_NODES):
    """Fill one page of a list aspect from offset within limit items and the byte and item budget.

    next_offset is present exactly while later entries remain (truncated is true
    then). The page is sized with a worst-case next_offset in place, so the
    finished page never exceeds the budget; an entry that cannot fit an empty
    page fails instead of returning a page that would never advance.
    """
    import json
    if type(offset) is not int or not 0 <= offset < MAX_ENTRIES:
        raise ValueError('offset out of bounds')
    if type(limit) is not int or not 1 <= limit <= MAX_LIMIT:
        raise ValueError('limit out of bounds')
    if len(entries) > MAX_ENTRIES:
        raise ValueError('network inventory entry bound exceeded')
    def measure(v, depth=0):
        if depth > 8: raise ValueError('result depth exceeded')
        if isinstance(v, str) and len(v) > 512: raise ValueError('result string exceeded')
        if isinstance(v, int) and not isinstance(v, bool) and not 0 <= v <= 9007199254740991: raise ValueError('result integer exceeded')
        if isinstance(v, dict):
            if len(v) > 32: raise ValueError('result object exceeded')
            return 1 + sum(measure(x, depth + 1) for x in v.values())
        if isinstance(v, list):
            if len(v) > MAX_LIMIT: raise ValueError('result entries exceeded')
            return 1 + sum(measure(x, depth + 1) for x in v)
        return 1
    def size(v):
        return len(json.dumps(v, separators=(',', ':'), allow_nan=False).encode('ascii'))
    block = {'entries': [], 'truncated': True, 'scope': scope, 'offset': offset,
             'total': len(entries), 'next_offset': MAX_ENTRIES - 1}
    result = {'aspect': aspect, name: block}
    used, count = size(result), measure(result)
    for entry in entries[offset:offset + limit]:
        # Each entry adds its bytes plus the separating comma after the first;
        # the entry sits three levels below the result root.
        grown = used + size(entry) + (1 if block['entries'] else 0)
        weight = measure(entry, 3)
        if grown > budget or count + weight > max_nodes:
            if not block['entries']:
                raise ValueError('network entry exceeds projection bound')
            break
        block['entries'].append(entry)
        used, count = grown, count + weight
    end = offset + len(block['entries'])
    if end < len(entries):
        block['next_offset'] = end
    else:
        del block['next_offset']
    block['truncated'] = end < len(entries)
    return result


def main():
    import json, os, re
    ASPECTS = ('links', 'addresses', 'neighbors', 'stats')
    p = {k:v for k,v in estus_runtime.request()[0].items() if v is not None}
    policy = estus_runtime.request()[1]
    for field in ('interfaces',):
        value = policy.get(field)
        if not (isinstance(value, list) and value):
            raise ValueError('operator policy requires an explicit ' + field + ' allowlist')
        if any(not isinstance(entry, str) for entry in value):
            raise ValueError('operator policy allowlist entries must be strings')
    SCOPE = 'approved_interfaces'
    def run(argv, timeout=5, accepted=(0,)):
        result = estus_runtime.run_bounded(
            argv, timeout=timeout, max_bytes=2097152, accepted=accepted)
        return result['stdout'], result['returncode']
    def ip(args):
        rows = json.loads(run([os.environ['ESTUS_EXEC_IP'],'-j']+args)[0])
        if not isinstance(rows,list) or len(rows)>MAX_ROWS: raise ValueError('network inventory entry bound exceeded')
        return rows
    def interface():
        value=p.get('interface',policy.get('interface'))
        if not estus_runtime.allowed(value, policy['interfaces']) or not re.fullmatch('[a-zA-Z0-9_.-]{1,15}',value or ''): raise ValueError('interface outside operator policy')
        return value
    def listed(name, entries):
        return page_entries(aspect, name, entries, p.get('offset', 0), p.get('limit', MAX_LIMIT), SCOPE)

    aspect=p.get('aspect')
    if aspect not in ASPECTS: raise ValueError('unsupported network aspect')
    if aspect=='links':
        args=['-d','link','show']
        if 'interface' in p: args+=['dev',interface()]
        out=[]
        for r in ip(args):
            if not estus_runtime.allowed(r['ifname'], policy['interfaces']): continue
            x={'interface':r['ifname'],'index':r['ifindex'],'mtu':r['mtu'],'state':r['operstate'],'flags':r.get('flags',[])}
            for k in ['address','master']:
                if k in r: x[k]=str(r[k])
            if 'info_kind' in r.get('linkinfo',{}): x['kind']=r['linkinfo']['info_kind']
            out.append(x)
        result=listed('links', out)
    elif aspect=='addresses':
        args=['address','show']
        if 'interface' in p: args+=['dev',interface()]
        out=[]
        for r in ip(args):
            if not estus_runtime.allowed(r['ifname'], policy['interfaces']): continue
            for a in r.get('addr_info',[]):
                if p.get('family',a['family'])!=a['family'] or p.get('scope',a['scope'])!=a['scope']: continue
                out.append({'interface':r['ifname'],'family':a['family'],'address':a['local'],'prefix_length':a['prefixlen'],'scope':a['scope']})
        result=listed('addresses', out)
    elif aspect=='neighbors':
        args=['-6' if p.get('family')=='inet6' else '-4','neighbor','show']
        selected=interface() if 'interface' in p else None
        if selected is not None: args+=['dev',selected]
        out=[]
        for r in ip(args):
            dev=selected if selected is not None else r['dev']
            if not estus_runtime.allowed(dev, policy['interfaces']): continue
            x={'destination':r['dst'],'interface':dev,'state':r.get('state',[])}
            if 'lladdr' in r: x['address']=r['lladdr']
            out.append(x)
        # The kernel table order shifts as entries age; a fixed order keeps pages disjoint.
        out.sort(key=lambda entry: (entry['interface'], entry['destination']))
        result=listed('neighbors', out)
    else:
        # Counters describe one interface, so it cannot be defaulted from policy.
        if 'interface' not in p: raise ValueError('interface is required for the stats aspect')
        dev=interface()
        r=ip(['-s','link','show','dev',dev])[0]
        stats=r.get('stats64',r.get('stats'))
        if stats is None: raise ValueError('interface statistics unavailable')
        counters={}
        for direction in ['rx','tx']:
            for key in ['bytes','packets','errors','dropped']: counters[direction+'_'+key]=stats[direction][key]
        result={'aspect':aspect,'stats':{'interface':dev,'counters':counters}}
    estus_runtime.emit(result, maximum=PAGE_BOUND)


if __name__ == "__main__":
    main()
