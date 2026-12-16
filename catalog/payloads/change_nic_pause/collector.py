import estus_runtime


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


def pause_state(reply):
    # A decoded `pause-get` reply as booleans; a missing or non-boolean field means
    # the driver does not report that capability.
    if not isinstance(reply, dict):
        raise ValueError('selected driver capability unavailable')
    state = {}
    for key in ('autoneg', 'rx', 'tx'):
        value = reply.get(key)
        if type(value) is not int or value not in (0, 1):
            raise ValueError('selected driver capability unavailable')
        state[key] = value == 1
    return state


def change(eth, dev, rx, tx):
    before = pause_state(eth.get('pause', dev))
    estus_runtime.mutation_started()
    eth.set('pause', dev, {'autoneg': 0, 'rx': int(rx), 'tx': int(tx)})
    after = pause_state(eth.get('pause', dev))
    if after != {'autoneg': False, 'rx': rx, 'tx': tx}:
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
    if type(p['rx']) is not bool: raise ValueError('boolean required')
    if type(p['tx']) is not bool: raise ValueError('boolean required')
    try:
        if policy['driver'] != '*' and eth.drvinfo(dev)['driver'] != policy['driver']: raise ValueError('driver outside reviewed policy')
        before, after = change(eth, dev, p['rx'], p['tx'])
    except eth.EthtoolError as error:
        print(json.dumps({'estus_error': {'code': failure_code(error)}}))
        sys.exit(1)
    estus_runtime.receipt({'interface':dev,'structured':True,'before':before,'after':after,'changed':before!=after,'verified':True,'persistence':'runtime_only'})


if __name__ == "__main__":
    main()
