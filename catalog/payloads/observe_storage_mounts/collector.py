import datetime
import json
import os
import re
import sys

import estus_runtime

PROJECTION_BOUND = 16384
MAX_NODES = 1024
MAX_MOUNTS = 256
MAX_PROBE_MOUNTS = 2048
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
    out = bytearray()
    index = 0
    length = len(value)
    while index < length:
        if (
            value[index] == '\\'
            and index + 3 < length
            and value[index + 1] in '0123'
            and value[index + 2] in '01234567'
            and value[index + 3] in '01234567'
        ):
            out.append(int(value[index + 1:index + 4], 8))
            index += 4
        else:
            out.extend(value[index].encode('utf-8'))
            index += 1
    return out.decode('utf-8', 'replace')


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
    capped = max(0, len(rows) - MAX_PROBE_MOUNTS)
    rows = rows[:MAX_PROBE_MOUNTS]

    mounts = []
    unreadable = 0
    for mount, device, kind in rows:
        record = {'mount': mount, 'device': device, 'fstype': kind}
        try:
            status = os.statvfs(mount)
        except OSError:
            # Kubelet and container mounts are often unreadable to the login
            # account. The record stays, without capacity fields.
            unreadable += 1
        else:
            record['size_total'] = status.f_blocks * status.f_frsize
            record['size_available'] = status.f_bavail * status.f_frsize
            record['inode_total'] = status.f_files
            record['inode_available'] = status.f_favail
        mounts.append(record)

    # Enforce MAX_MOUNTS by dropping unreadable mounts from the end first, so
    # readable filesystems beyond index 255 survive on busy container nodes.
    while len(mounts) > MAX_MOUNTS:
        index = len(mounts) - 1
        if unreadable:
            while 'size_total' in mounts[index]:
                index -= 1
            unreadable -= 1
        del mounts[index]
        capped += 1

    result = {
        'source': 'proc mounts',
        'observed_at': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
        'unavailable': ['mounts.capacity'] if unreadable else [],
        'mounts': mounts,
        'truncated': capped > 0,
        'omitted_records': capped,
    }
    # Over budget, drop the last mount without capacity first, so readable
    # filesystems outlast unreadable kubelet and container mounts.
    while True:
        encoded = json.dumps(result, separators=(',', ':'), allow_nan=False)
        if len(encoded.encode('utf-8')) <= PROJECTION_BOUND and node_count(result) <= MAX_NODES:
            return result
        if not mounts:
            raise estus_runtime.BoundExceeded('selected record exceeds projection budget')
        index = len(mounts) - 1
        if unreadable:
            while 'size_total' in mounts[index]:
                index -= 1
            unreadable -= 1
            if not unreadable:
                result['unavailable'] = []
        del mounts[index]
        result['truncated'] = True
        result['omitted_records'] += 1


def main():
    path, fstype = estus_runtime.request()
    validate_filters(path, fstype)
    # /proc/mounts is a symlink and the runtime reads with O_NOFOLLOW. A busy
    # Kubernetes node can list well over a thousand mounts.
    data = estus_runtime.read_bytes('/proc/self/mounts', maximum=1048576, optional=True)
    if data is None:
        print(json.dumps({'estus_error': {'code': 'unsupported_platform'}}))
        sys.exit(1)
    rows = []
    # One mount point that is not UTF-8 must not fail the whole listing.
    for line in data.decode('utf-8', 'replace').splitlines():
        columns = line.split()
        if len(columns) < 3:
            continue
        rows.append((unescape_octal(columns[1]), unescape_octal(columns[0]), columns[2]))
    print(json.dumps(collect(rows, path, fstype), separators=(',', ':'), allow_nan=False))


if __name__ == '__main__':
    main()
