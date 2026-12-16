import re
import estus_runtime

APPROVED = ('dummy', 'estus_catalog')
EMIT_MAXIMUM = 4096
MODULE_FILE = re.compile(r'^(.+)\.ko(\.(xz|zst|gz|bz2))?$')
RECORD = re.compile(r'^([A-Za-z_][A-Za-z0-9_]*)(=|:[ \t]*)')


def parse_proc_modules(text):
    """Loaded module names from /proc/modules (optional 7th taint column, `-` or `a,b,` dependents)."""
    rows = text.splitlines()
    if len(rows) > 1024:
        raise ValueError('module list exceeds bound')
    names = []
    for line in rows:
        p = line.split()
        if len(p) < 5 or not re.fullmatch(r'[A-Za-z0-9_]+', p[0]):
            raise ValueError('malformed loaded module record')
        names.append(estus_runtime.check_text(p[0], 64))
    return names


def parse_plan(text, name):
    """Split `modprobe --dry-run --verbose` output into plan lines and the target's
    effective insmod options, in the order modprobe will pass them.

    Module paths may be compressed (`.ko.xz`, `.ko.zst`) and distro files such as
    /usr/lib/modprobe.d/systemd.conf prepend options, so the same key can repeat
    (`numdummies=0 numdummies=1`); the kernel applies them left to right."""
    lines = text.splitlines()
    if len(lines) > 128:
        raise ValueError('load plan exceeds bound')
    wanted = name.replace('-', '_')
    plan, options = [], []
    for line in lines:
        plan.append(estus_runtime.check_text(line, 4096))
        tokens = line.split()
        if len(tokens) >= 2 and tokens[0] == 'insmod':
            found = MODULE_FILE.match(tokens[1].rsplit('/', 1)[-1])
            if found and found.group(1).replace('-', '_') == wanted:
                options = [estus_runtime.check_text(t, 256) for t in tokens[2:]]
                if len(options) > 64:
                    raise ValueError('module options exceed bound')
    return {'plan': plan, 'effective_options': options}


def validate_metadata(raw):
    """The module must be known to modinfo; records follow the mixed `key=value` / `key:` styles."""
    records = raw.split('\x00')
    if len(records) > 1024:
        raise ValueError('module metadata exceeds record bound')
    for row in records:
        if row.strip() and not RECORD.match(row):
            raise ValueError('malformed module metadata')


def main():
    import datetime, os, platform

    if platform.system() != 'Linux':
        raise ValueError('requires Linux')
    name = estus_runtime.request()[0]['name']
    if name not in APPROVED:
        raise ValueError('module name not approved')
    env = {'SYSTEMD_COLORS': '0', 'SYSTEMD_PAGER': 'cat'}

    def checked(argv):
        return estus_runtime.run_bounded(argv, timeout=12, max_bytes=262144, accepted=None, env=env)['stdout']

    validate_metadata(checked([os.environ['ESTUS_EXEC_MODINFO'], '-0', name]))
    parsed = parse_plan(checked([os.environ['ESTUS_EXEC_MODPROBE'], '--show-depends', '--dry-run', '--verbose', name]), name)
    loaded = name in parse_proc_modules(estus_runtime.read_bytes('/proc/modules', 262144).decode('ascii'))
    result = {'boot_id': estus_runtime.boot_id(), 'source': 'Linux procfs/sysfs; installed target utilities', 'unavailable': [],
              'name': name, 'plan': parsed['plan'], 'effective_options': parsed['effective_options'],
              'permission_granted': False, 'loaded': loaded, 'hooks_may_execute_on_load': True,
              'scope': 'installed dependencies and effective modprobe configuration; preview can race; not a trust or loadability proof'}
    result['observed_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')
    estus_runtime.emit(result, EMIT_MAXIMUM)


if __name__ == "__main__":
    main()
