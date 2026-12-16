import os
import stat
import estus_runtime

APPROVED = ('dummy', 'estus_catalog')


def parse_readback(text):
    """Integer value of a sysfs parameter readback, or None when it is not numeric.

    The kernel reads booleans back as `Y`/`N` whatever was written (`1`, `0`, `y`, `n`
    are all accepted on write); other integers, including negative ones, read as decimal."""
    text = text.strip()
    if text in ('Y', 'y'):
        return 1
    if text in ('N', 'n'):
        return 0
    try:
        return int(text, 10)
    except ValueError:
        return None


def parameter_state(path):
    """(exists, writable, current text) without ever creating anything.

    `writable` needs the owner write bit and the caller's effective write access; a
    mode-0 parameter has no sysfs file at all, so it reads as absent."""
    try:
        mode = os.stat(path).st_mode
    except FileNotFoundError:
        return False, False, None
    if not stat.S_ISREG(mode):
        return False, False, None
    data = estus_runtime.read_bytes(path, 4096, optional=True)
    if data is None:
        return False, False, None
    writable = bool(mode & stat.S_IWUSR) and os.access(path, os.W_OK)
    return True, writable, estus_runtime.check_text(data.decode('utf-8').strip(), 4096)


def main():
    import datetime, platform
    if platform.system() != 'Linux':
        raise ValueError('requires Linux')
    a = estus_runtime.request()[0]
    name, parameter, value = a['name'], a['parameter'], a['value']
    if name not in APPROVED:
        raise ValueError('module name not approved')
    if parameter != 'value' or name != 'estus_catalog' or type(value) is not int or not 0 <= value <= 1024:
        raise ValueError('module/parameter/value combination not approved')
    path = '/sys/module/' + name + '/parameters/' + parameter
    result = {'boot_id': estus_runtime.boot_id(), 'source': 'Linux procfs/sysfs; installed target utilities', 'unavailable': [],
              'name': name, 'parameter': parameter, 'requested_value': value, 'quiescence_proven': False,
              'mutation_attempted': False}
    exists, writable, previous = parameter_state(path)
    if not exists or not writable:
        result.update({'outcome': 'unsupported', 'postcondition_verified': False})
    else:
        result['previous_value'] = previous
        try:
            estus_runtime.mutation_started()
            with open(path, 'w', encoding='ascii') as f:
                result['mutation_attempted'] = True
                f.write(str(value) + '\n')
            after = estus_runtime.read_bytes(path, 4096).decode('ascii').strip()
            verified = parse_readback(after) == value
            result.update({'observed_value': after, 'postcondition_verified': verified,
                           'outcome': 'verified' if verified else 'failed'})
        except OSError:
            result.update({'outcome': 'uncertain', 'postcondition_verified': False})
    result['observed_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')
    estus_runtime.receipt(result)


if __name__ == "__main__":
    main()
