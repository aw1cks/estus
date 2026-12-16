import re
import estus_runtime

APPROVED = ('dummy', 'estus_catalog')
KEEP = ('filename', 'name', 'license', 'description', 'depends', 'softdep', 'vermagic',
        'signer', 'sig_key', 'sig_hashalgo', 'parm', 'parmtype')
# kmod 28 `modinfo -0` mixes styles: `filename:` and `parm:` use a colon plus padding,
# every other record is `key=value`. The first non-key character decides the style.
RECORD = re.compile(r'^([A-Za-z_][A-Za-z0-9_]*)(=|:[ \t]*)')
EMIT_MAXIMUM = 8192  # 51 `parm` records of a real sfc module need about 5.2 KiB
MAX_RECORDS = 1024
MAX_VALUES_PER_KEY = 128


def parse_modinfo(raw):
    """Return (metadata, notes) from NUL separated `modinfo -0` output."""
    if not isinstance(raw, str) or len(raw) > 262144:
        raise ValueError('module metadata exceeds bound')
    records = raw.split('\x00')
    if len(records) > MAX_RECORDS:
        raise ValueError('module metadata exceeds record bound')
    values, notes = {}, []
    for row in records:
        if not row.strip():
            continue
        match = RECORD.match(row)
        if not match:
            raise ValueError('malformed module metadata')
        key = match.group(1)
        if key not in KEEP:
            continue
        value = row[match.end():].strip()
        if len(value) > 4096:
            notes.append('metadata ' + key + ' record exceeds 4096 characters; omitted')
            continue
        bucket = values.setdefault(key, [])
        if len(bucket) >= MAX_VALUES_PER_KEY:
            if not any(n.startswith('metadata ' + key + ' ') for n in notes):
                notes.append('metadata ' + key + ' truncated at ' + str(MAX_VALUES_PER_KEY) + ' records')
            continue
        bucket.append(estus_runtime.check_text(value, 4096))
    return values, notes


def parse_proc_modules(text):
    """Loaded modules from /proc/modules; tolerates the optional taint column,
    a trailing comma in the dependents list, `-` for none and a zero load address."""
    rows = text.splitlines()
    if len(rows) > 1024:
        raise ValueError('module list exceeds bound')
    values = []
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
        values.append({'name': estus_runtime.check_text(p[0], 64), 'size_bytes': size, 'references': refs,
                       'holders': [estus_runtime.check_text(h, 64) for h in holders],
                       'state': estus_runtime.check_text(p[4], 32)})
    return values


def main():
    import datetime, os, platform
    if platform.system() != 'Linux':
        raise ValueError('requires Linux')
    a = estus_runtime.request()[0]
    name = a['name']
    if name not in APPROVED:
        raise ValueError('module name not approved')
    raw = estus_runtime.run_bounded(
        [os.environ['ESTUS_EXEC_MODINFO'], '-0', name], timeout=12, max_bytes=262144, accepted=None,
        env={'SYSTEMD_COLORS': '0', 'SYSTEMD_PAGER': 'cat'})['stdout']
    metadata, notes = parse_modinfo(raw)
    loaded = any(v['name'] == name for v in parse_proc_modules(
        estus_runtime.read_bytes('/proc/modules', 262144).decode('ascii')))
    result = {'boot_id': estus_runtime.boot_id(), 'source': 'Linux procfs/sysfs; installed target utilities',
              'unavailable': notes[:32], 'name': name, 'metadata': metadata, 'loaded': loaded,
              'signer_is_trust_proof': False}
    # Signature is metadata only; kernel policy, keys, hooks and current state still decide loadability.
    result['observed_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')
    estus_runtime.emit(result, EMIT_MAXIMUM)


if __name__ == "__main__":
    main()
