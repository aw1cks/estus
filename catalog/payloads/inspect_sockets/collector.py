import estus_runtime
def parse_endpoint(endpoint):
    address, port = endpoint.rsplit(':', 1)
    zone = ''
    if address.startswith('['):
        end = address.find(']')
        if end != -1:
            zone = address[end + 1:]
            address = address[1:end]
    if '%' in address:
        bare, suffix = address.split('%', 1)
        zone = '%' + suffix
    else:
        bare = address
    return bare + zone, bare, port


def main():
    import json, os
    p = {k:v for k,v in estus_runtime.request()[0].items() if v is not None}
    policy = estus_runtime.request()[1]
    ports = policy.get('ports')
    if not (isinstance(ports, list) and ports) or any(port != '*' and (isinstance(port, bool) or not isinstance(port, int)) for port in ports):
        raise ValueError('operator policy requires an explicit ports allowlist')
    if 'local_port' in p and '*' not in ports and p['local_port'] not in ports:
        raise ValueError('local port outside operator policy')
    SCOPE = 'current_network_namespace'
    def run(argv, timeout=5, accepted=(0,)):
        result = estus_runtime.run_bounded(
            argv, timeout=timeout, max_bytes=131072, accepted=accepted)
        return result['stdout'], result['returncode']
    def emit(value):
        if 'entries' in value:
            entries=value['entries']
            maximum=p.get('limit',16)
            value['entries']=entries[:maximum]
            value['truncated']=len(entries)>maximum
            value.setdefault('scope',SCOPE)
        def measure(v,depth=0):
            if depth>8: raise ValueError('result depth exceeded')
            if isinstance(v,str) and len(v)>512: raise ValueError('result string exceeded')
            if isinstance(v,int) and not isinstance(v,bool) and not 0<=v<=9007199254740991: raise ValueError('result integer exceeded')
            if isinstance(v,dict):
                if len(v)>32: raise ValueError('result object exceeded')
                return 1+sum(measure(x,depth+1) for x in v.values())
            if isinstance(v,list):
                if len(v)>128: raise ValueError('result entries exceeded')
                return 1+sum(measure(x,depth+1) for x in v)
            return 1
        while True:
            nodes=measure(value)
            raw=json.dumps(value,separators=(',',':'),allow_nan=False,ensure_ascii=True)
            if nodes<=256 and len(raw.encode('ascii'))<=4096: break
            if 'entries' not in value or not value['entries']: raise ValueError('result exceeds projection budget')
            value['entries'].pop()
            value['truncated']=True
        print(raw)

    proto=p.get('protocol','tcp')
    args=[os.environ['ESTUS_EXEC_SS'],'-H','-n','-O','-a','-t' if proto=='tcp' else '-u']
    text,_=run(args)
    out=[]
    for line in text.splitlines():
        if len(line)>2048: raise ValueError('socket line bound exceeded')
        cells=line.split()
        if len(cells)!=5: raise ValueError('unexpected socket inspection format')
        state,rq,sq,local,peer=cells
        la,la_bare,lp=parse_endpoint(local)
        pa,_pa_bare,pp=parse_endpoint(peer)
        if p.get('state')=='listening' and state not in ('LISTEN','UNCONN'): continue
        if p.get('state')=='established' and state!='ESTAB': continue
        if 'address' in p and p['address'] not in (la, la_bare): continue
        if 'local_port' in p and lp!=str(p['local_port']): continue
        # Only sockets bound to an approved local port are reported.
        if lp=='*' or ('*' not in ports and int(lp) not in ports): continue
        out.append({'protocol':proto,'state':state,'local_address':la,'local_port':0 if lp=='*' else int(lp),'peer_address':pa,'peer_port':0 if pp=='*' else int(pp),'receive_queue':int(rq),'send_queue':int(sq)})
    emit({'entries':out,'process_attribution':'not_collected'})


if __name__ == "__main__":
    main()
