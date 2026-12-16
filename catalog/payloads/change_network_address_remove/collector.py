import estus_runtime
def main():
    import json, os, ipaddress, re
    p = {k:v for k,v in estus_runtime.request()[0].items() if v is not None}
    policy = estus_runtime.request()[1]
    for field in ('interfaces', 'addresses'):
        value = policy.get(field)
        if not (isinstance(value, list) and value):
            raise ValueError('operator policy requires an explicit ' + field + ' allowlist')
        if any(not isinstance(entry, str) for entry in value):
            raise ValueError('operator policy allowlist entries must be strings')
    def run(argv, timeout=5, accepted=(0,)):
        result = estus_runtime.run_bounded(
            argv, timeout=timeout, max_bytes=131072, accepted=accepted)
        return result['stdout'], result['returncode']
    def ip(args):
        rows = json.loads(run([os.environ['ESTUS_EXEC_IP'],'-j']+args)[0])
        if not isinstance(rows,list) or len(rows)>512: raise ValueError('network inventory entry bound exceeded')
        return rows
    def interface():
        value=p.get('interface',policy.get('interface'))
        if not estus_runtime.allowed(value, policy['interfaces']) or not re.fullmatch('[a-zA-Z0-9_.-]{1,15}',value or ''): raise ValueError('interface outside operator policy')
        return value

    dev=interface()
    address=str(ipaddress.ip_interface(p['address']))
    if (not estus_runtime.allowed(dev, policy['interfaces'])) or (not estus_runtime.allowed(address, policy['addresses'])): raise ValueError('address mutation outside policy')
    estus_runtime.mutation_started()
    run([os.environ['ESTUS_EXEC_IP'],'address','del',address,'dev',dev])
    a=ipaddress.ip_interface(address)
    found=any(x.get('local')==str(a.ip) and x.get('prefixlen')==a.network.prefixlen for r in ip(['address','show','dev',dev]) for x in r.get('addr_info',[]))
    if found!=False: raise ValueError('address readback mismatch')
    estus_runtime.receipt({'interface':dev,'operation':'network_address_remove','verified':True,'persistence':'runtime_only'})


if __name__ == "__main__":
    main()
