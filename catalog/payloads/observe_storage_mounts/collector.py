import datetime
import json
import os
import re
import sys

import estus_runtime

PROJECTION_BOUND = 4096
MAX_NODES = 256
MAX_MOUNTS = 256
MAX_PATH = 4096
FSTYPE_PATTERN = re.compile(r'[A-Za-z0-9._-]{1,32}')
MOUNT_FIELDS = [
    'mount',
    'device',
    'fstype',
    'size_total',
    'size_available',
    'inode_total',
    'inode_available',
]


def node_count(value):
    if isinstance(value, dict):
        return 1 + sum(node_count(item) for item in value.values())
    if isinstance(value, list):
        return 1 + sum(node_count(item) for item in value)
    return 1


def unescape_octal(value):
    out = []
    index = 0
    while index < len(value):
        if value[index] == '\\' and index + 3 < len(value) and value[index + 1:index + 4].isdigit():
            try:
                out.append(chr(int(value[index + 1:index + 4], 8)))
            except ValueError:
                out.append(value[index])
        else:
            out.append(value[index])
        index += 1
    return ''.join(out)


def path_components(path):
    # Purely lexical normalisation: no symlink resolution and no filesystem access.
    parts = []
    for part in path.split('/'):
        if part in ('', '.'):
            continue
        if part == '..':
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return parts


def validate_filters(path, fstype):
    if path is not None:
        if not isinstance(path, str) or not 1 <= len(path) <= MAX_PATH or path[0] != '/' or '\x00' in path:
            raise ValueError('path must be an absolute path')
    if fstype is not None:
        if not isinstance(fstype, str) or not FSTYPE_PATTERN.fullmatch(fstype):
            raise ValueError('invalid filesystem type')


def select_rows(rows, path, fstype):
    """Apply the optional filters to (mount, device, fstype) rows.

    path keeps only the mount that contains it: the longest mount point that is a
    whole-component prefix of path, with the last table entry winning an overmount.
    fstype then keeps only rows of exactly that type, so a path on another type
    yields no mount rather than the nearest ancestor of the wanted type.
    """
    if path is not None:
        target = path_components(path)
        best = None
        best_length = -1
        for row in rows:
            parts = path_components(row[0])
            if len(parts) >= best_length and target[:len(parts)] == parts:
                best, best_length = row, len(parts)
        rows = [] if best is None else [best]
    if fstype is not None:
        rows = [row for row in rows if row[2] == fstype]
    return rows


def collect(rows, path=None, fstype=None):
    validate_filters(path, fstype)
    # Filters run before the row cap and the projection budget, so truncation
    # describes only the selected mounts.
    rows = select_rows(rows, path, fstype)
    if len(rows) > MAX_MOUNTS:
        rows = rows[:MAX_MOUNTS]

    unavailable = []
    mounts = []
    # Number of unavailable entries each mount contributed, so that dropping a
    # mount from the projection drops its entries as well.
    gaps = []
    for mount, device, kind in rows:
        record = {'mount': mount, 'device': device, 'fstype': kind}
        try:
            status = os.statvfs(mount)
        except OSError:
            fields = ('size_total', 'size_available', 'inode_total', 'inode_available')
            unavailable.extend(mount + '.' + field for field in fields)
            gaps.append(len(fields))
        else:
            record['size_total'] = status.f_blocks * status.f_frsize
            record['size_available'] = status.f_bavail * status.f_frsize
            record['inode_total'] = status.f_files
            record['inode_available'] = status.f_favail
            gaps.append(0)
        mounts.append(record)

    result = {
        'source': 'proc mounts',
        'observed_at': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
        'unavailable': unavailable,
        'mounts': mounts,
        'truncated': False,
        'omitted_records': 0,
    }
    while True:
        encoded = json.dumps(result, separators=(',', ':'), allow_nan=False)
        if len(encoded.encode('utf-8')) <= PROJECTION_BOUND and node_count(result) <= MAX_NODES:
            return result
        if not mounts:
            raise ValueError('selected record exceeds projection budget')
        mounts.pop()
        dropped = gaps.pop()
        if dropped:
            del unavailable[-dropped:]
        result['truncated'] = True
        result['omitted_records'] += 1


def main():
    path, fstype = estus_runtime.request()
    validate_filters(path, fstype)
    # /proc/mounts is a symlink and the runtime reads with O_NOFOLLOW.
    data = estus_runtime.read_bytes('/proc/self/mounts', maximum=262144, optional=True)
    if data is None:
        print(json.dumps({'estus_error': {'code': 'unsupported_platform'}}))
        sys.exit(1)
    rows = []
    for line in data.decode('utf-8', 'strict').splitlines():
        columns = line.split()
        if len(columns) < 3:
            continue
        rows.append((unescape_octal(columns[1]), unescape_octal(columns[0]), columns[2]))
    print(json.dumps(collect(rows, path, fstype), separators=(',', ':'), allow_nan=False))


if __name__ == '__main__':
    main()
