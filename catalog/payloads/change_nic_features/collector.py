import estus_runtime

# ethtool -K gro is the kernel feature `rx-gro`.
GRO = 'rx-gro'


def failure_code(error):
    # Closed estus_error code for a failed ethtool netlink request.
    import errno
    names = [cls.__name__ for cls in type(error).__mro__]
    if 'Unavailable' in names or 'Unsupported' in names:
        return 'unsupported_platform'
    if 'PermissionDenied' in names:
        return 'permission_denied'
    if 'NotFound' in names:
        return 'target_not_found'
    if getattr(error, 'errno', None) == errno.ETIMEDOUT:
        return 'timeout'
    return 'dependency_unavailable'


def gro_state(reply):
    # A decoded `features-get` reply: the active bitset says whether GRO is on; a
    # feature outside `hw` or inside `nochange` is fixed (ethtool shows [fixed]).
    if not isinstance(reply, dict) or 'active' not in reply or 'hw' not in reply:
        raise ValueError('selected driver capability unavailable')
    if GRO not in reply['hw'] or GRO in reply.get('nochange', []):
        raise ValueError('GRO feature is fixed')
    return {'enabled': GRO in reply['active']}


def change(eth, dev, enabled):
    before = gro_state(eth.get('features', dev))
    estus_runtime.mutation_started()
    wanted = eth.bitset(on=[GRO]) if enabled else eth.bitset(off=[GRO])
    eth.set('features', dev, {'wanted': wanted})
    after = gro_state(eth.get('features', dev))
    if after != {'enabled': enabled}:
        raise ValueError('NIC mutation readback mismatch; partial effects possible, no automatic recovery')
    return before, after


def main():
    import json, os, re, sys
    import estus_ethtool as eth
    p=estus_runtime.request()[0]; policy=estus_runtime.request()[1]
    dev=p['interface']
    if (policy['interface'] != '*' and dev != policy['interface']) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', dev): raise ValueError('interface outside operator policy')
    with open('/sys/class/net/'+dev+'/address') as f: mac=f.read(64).strip()
    if policy['mac'] != '*' and mac != policy['mac']: raise ValueError('interface identity mismatch')
    if os.geteuid()!=0 or policy.get('allow_runtime_tuning') is not True: raise ValueError('privileged operator runtime tuning policy required')
    if type(p['enabled']) is not bool: raise ValueError('boolean required')
    try:
        if policy['driver'] != '*' and eth.drvinfo(dev)['driver'] != policy['driver']: raise ValueError('driver outside reviewed policy')
        before, after = change(eth, dev, p['enabled'])
    except eth.EthtoolError as error:
        print(json.dumps({'estus_error': {'code': failure_code(error)}}))
        sys.exit(1)
    estus_runtime.receipt({'interface':dev,'structured':True,'before':before,'after':after,'changed':before!=after,'verified':True,'persistence':'runtime_only'})


if __name__ == "__main__":
    main()
