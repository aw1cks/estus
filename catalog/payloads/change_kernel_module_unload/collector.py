import re
import estus_runtime

APPROVED = ('dummy', 'estus_catalog')


def parse_proc_modules(text):
    """Loaded modules from /proc/modules: optional 7th taint column `(OE)`, dependents
    `a,b,` (trailing comma) or `-`, load address zero for non-root readers."""
    rows = text.splitlines()
    if len(rows) > 1024:
        raise ValueError('module list exceeds bound')
    values = {}
    for line in rows:
        p = line.split()
        if len(p) < 5 or not re.fullmatch(r'[A-Za-z0-9_]+', p[0]):
            raise ValueError('malformed loaded module record')
        size, refs = int(p[1]), int(p[2])
        if not 0 <= size <= 9007199254740991 or not 0 <= refs <= 9007199254740991:
            raise ValueError('module integer outside range')
        holders = [h for h in p[3].split(',') if h] if p[3] != '-' else []
        if len(holders) > 128:
            raise ValueError('holders exceed bound')
        values[estus_runtime.check_text(p[0], 64)] = {'references': refs, 'holders': holders, 'state': p[4]}
    return values


def usage_blockers(entry):
    """Reasons modprobe --remove would be refused: references or dependents."""
    reasons = []
    if entry['references'] > 0:
        reasons.append('module has ' + str(entry['references']) + ' reference(s)')
    if entry['holders']:
        reasons.append('module has dependents: ' + ','.join(entry['holders'][:8]))
    if entry['state'] != 'Live':
        reasons.append('module state is ' + entry['state'])
    return reasons


def interface_blockers(links, default_devices, name, drivers):
    """Network interfaces owned by the module that removal would drop while in use.

    `links` is the decoded `ip --json --details address show` list (empty `{}` objects
    are ignored), `default_devices` the devices carrying a default route and `drivers`
    maps interface -> owning module name read from sysfs."""
    wanted = name.replace('-', '_')
    reasons = []
    for link in links:
        if not isinstance(link, dict) or not isinstance(link.get('ifname'), str):
            continue
        ifname = link['ifname']
        kind = (link.get('linkinfo') or {}).get('info_kind')
        owner = drivers.get(ifname) or (kind if isinstance(kind, str) else None)
        if owner is None or owner.replace('-', '_') != wanted:
            continue
        flags = link.get('flags') or []
        if 'UP' in flags:
            reasons.append('interface ' + ifname + ' is up')
        if link.get('addr_info'):
            reasons.append('interface ' + ifname + ' has addresses')
        if ifname in default_devices:
            reasons.append('interface ' + ifname + ' carries the default route')
    return reasons


def main():
    import datetime, json, os, platform
    if platform.system() != 'Linux':
        raise ValueError('requires Linux')
    name = estus_runtime.request()[0]['name']
    if name not in APPROVED:
        raise ValueError('module name not approved')
    env = {'SYSTEMD_COLORS': '0', 'SYSTEMD_PAGER': 'cat'}

    def run(argv):
        return estus_runtime.run_bounded(argv, timeout=12, max_bytes=262144, accepted=None, env=env)

    def modules():
        return parse_proc_modules(estus_runtime.read_bytes('/proc/modules', 262144).decode('ascii'))

    def taint():
        value = int(estus_runtime.read_bytes('/proc/sys/kernel/tainted', 128).strip())
        if not 0 <= value <= 9007199254740991:
            raise ValueError('taint exceeds bound')
        return value

    def links_and_defaults():
        ip = os.environ['ESTUS_EXEC_IP']
        links = json.loads(run([ip, '--json', '--details', 'address', 'show'])['stdout'])
        if not isinstance(links, list) or len(links) > 1024:
            raise ValueError('link observation exceeds bound')
        defaults = set()
        for family in ('-4', '-6'):
            routes = json.loads(run([ip, '--json', family, 'route', 'show', 'default'])['stdout'])
            if not isinstance(routes, list) or len(routes) > 1024:
                raise ValueError('route observation exceeds bound')
            for route in routes:
                if isinstance(route, dict) and isinstance(route.get('dev'), str):
                    defaults.add(route['dev'])
                for hop in (route.get('nexthops') or []) if isinstance(route, dict) else []:
                    if isinstance(hop, dict) and isinstance(hop.get('dev'), str):
                        defaults.add(hop['dev'])
        return links, defaults

    def drivers(links):
        found = {}
        for link in links:
            ifname = link.get('ifname') if isinstance(link, dict) else None
            if not isinstance(ifname, str) or '/' in ifname or ifname in ('.', '..'):
                continue
            path = '/sys/class/net/' + ifname + '/device/driver/module'
            if os.path.islink(path):
                found[ifname] = os.path.basename(os.path.realpath(path))
        return found

    before_modules = modules()
    before = set(before_modules)
    taint_before = taint()
    blockers = []
    if name in before_modules:
        blockers = usage_blockers(before_modules[name])
        links, defaults = links_and_defaults()
        blockers += interface_blockers(links, defaults, name, drivers(links))
    result = {'boot_id': estus_runtime.boot_id(), 'source': 'Linux procfs/sysfs; installed target utilities', 'unavailable': [], 'name': name}
    # A refusal lists its reasons in `unavailable` (the projection has no separate field).
    if blockers:
        # Refused before any mutation: nothing was attempted, nothing changed.
        result.update({'outcome': 'refused', 'command_returncode': 0, 'postcondition_verified': False,
                       'loaded_before': True, 'loaded_after': True, 'added_modules': [], 'removed_modules': [],
                       'taint_before': taint_before, 'taint_after': taint_before, 'hooks_may_have_executed': False,
                       'quiescence_proven': False})
        result['unavailable'] = ['refused: ' + estus_runtime.check_text(r, 100) for r in blockers[:8]]
    else:
        estus_runtime.mutation_started()
        mutation = run([os.environ['ESTUS_EXEC_MODPROBE'], '--remove', '--verbose', name])
        after = set(modules())
        verified = name not in after
        result.update({'outcome': 'uncertain' if mutation['timed_out'] else ('verified' if verified and mutation['returncode'] == 0 else 'failed'),
                       'command_returncode': mutation['returncode'], 'postcondition_verified': verified,
                       'loaded_before': name in before, 'loaded_after': name in after,
                       'added_modules': sorted(after - before), 'removed_modules': sorted(before - after),
                       'taint_before': taint_before, 'taint_after': taint(), 'hooks_may_have_executed': True,
                       'quiescence_proven': False})
    result['observed_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')
    estus_runtime.receipt(result)


if __name__ == "__main__":
    main()
