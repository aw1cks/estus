import os
import re
import stat
import estus_runtime

# A kernel module name; sysfs and /proc/modules spell it with `_`.
MODULE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_-]{0,54}')
NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}')
MAX_PARAMETERS = 64  # real sfc exports 49
MAX_VALUE = 128
EMIT_MAXIMUM = 8192  # 49 sfc parameters encode to about 4.6 KiB


def parse_parameters(entries, notes=None):
    """Projection records from [(name, mode, raw_bytes_or_None)], sorted by name.

    `raw_bytes` is None when the file could not be read. Values are shown verbatim
    (`Y`/`N` booleans, negative integers, `(null)`, empty strings)."""
    notes = [] if notes is None else notes
    if len(entries) > 4096:
        raise ValueError('parameter count exceeds bound')
    entries = sorted(entries, key=lambda e: e[0])
    if len(entries) > MAX_PARAMETERS:
        notes.append(str(len(entries) - MAX_PARAMETERS) + ' parameters after the first '
                     + str(MAX_PARAMETERS) + ' by name omitted')
        entries = entries[:MAX_PARAMETERS]
    records = []
    for parameter, mode, data in entries:
        if not NAME.fullmatch(parameter):
            raise ValueError('unexpected parameter name')
        record = {'parameter': parameter, 'supported': True, 'writable': bool(mode & stat.S_IWUSR), 'source': 'sysfs'}
        if data is None:
            notes.append(parameter + ': value unreadable')
        else:
            text = data.decode('utf-8', 'replace').strip()
            if len(text) > MAX_VALUE:
                notes.append(parameter + ': value exceeds ' + str(MAX_VALUE) + ' characters; omitted')
            else:
                record['value'] = estus_runtime.check_text(text, MAX_VALUE)
        records.append(record)
    return records


def collect(name):
    base = '/sys/module/' + name
    loaded = os.path.isdir(base)
    if not loaded:
        with open('/proc/modules', 'rb') as source:
            listing = source.read(262145)
        if len(listing) > 262144:
            raise ValueError('module list exceeds bound')
        for line in listing.decode('ascii').splitlines():
            if line.split(' ', 1)[0] == name:
                loaded = True
                break
    if not loaded:
        raise FileNotFoundError('module not loaded')
    # A loaded module may have no parameters/ directory at all: the kernel only
    # exports parameters whose sysfs mode is non-zero (dummy.numdummies is mode 0).
    try:
        names = os.listdir(base + '/parameters')
    except FileNotFoundError:
        return [], []
    notes, entries = [], []
    for parameter in names:
        path = base + '/parameters/' + parameter
        try:
            mode = os.stat(path).st_mode
        except OSError:
            continue
        try:
            data = estus_runtime.read_bytes(path, 4096, optional=True)
        except OSError:
            data = None
        entries.append((parameter, mode, data))
    return parse_parameters(entries, notes), notes


def main():
    import datetime, platform
    if platform.system() != 'Linux':
        raise ValueError('requires Linux')
    name = estus_runtime.request()[0]['name']
    if not isinstance(name, str) or not MODULE.fullmatch(name):
        raise ValueError('invalid module name')
    name = name.replace('-', '_')
    parameters, notes = collect(name)
    result = {'boot_id': estus_runtime.boot_id(), 'source': 'Linux procfs/sysfs; installed target utilities',
              'unavailable': notes[:32], 'name': name, 'parameters': parameters,
              'approval_scope': 'any installed or built-in module name; a loaded module without exported parameters returns an empty set'}
    result['observed_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')
    estus_runtime.emit(result, EMIT_MAXIMUM)


if __name__ == "__main__":
    main()
