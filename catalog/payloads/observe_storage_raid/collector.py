import datetime, os, re
import estus_runtime

# Unprivileged sources only: /proc/mdstat and /sys/class/block/mdN/md. Neither mdadm
# nor root is needed, so the observation works on every host that runs the md driver.
DEVICE = re.compile(r'/dev/(md[0-9]{1,5})')
REDUNDANT_LEVELS = ('raid1', 'raid4', 'raid5', 'raid6', 'raid10')
MEMBER_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,47}')
SUPERBLOCK = re.compile(r'super (\S{1,32})')
MAX_MEMBERS = 32
MAX_ARRAYS = 256
MDSTAT_BOUND = 65536


def parse_attribute(raw):
    if len(raw) > 256:
        raise ValueError('MD attribute exceeds bound')
    value = raw.decode('ascii').strip()
    if not value or len(value) > 128:
        raise ValueError('invalid MD attribute')
    return value


def parse_mdstat(text):
    """Arrays named in /proc/mdstat, as {name: superblock or None}.

    An empty file (`Personalities : ` / `unused devices: <none>`) names no array.
    State, level and members come from sysfs; mdstat adds the superblock format
    (`1.0`, `1.2`, `external:imsm`), which sysfs only exposes per member.
    """
    arrays = {}
    current = None
    for line in text.splitlines():
        if line[:1] not in (' ', '\t') and line.strip():
            fields = line.split(' ', 2)
            if len(fields) >= 3 and fields[1] == ':' and re.fullmatch(r'md[0-9]{1,5}', fields[0]):
                if fields[0] in arrays or len(arrays) >= MAX_ARRAYS:
                    raise ValueError('invalid mdstat')
                current = fields[0]
                arrays[current] = None
            else:
                current = None
        elif current is not None and arrays[current] is None:
            found = SUPERBLOCK.search(line)
            if found:
                arrays[current] = found.group(1)
    return arrays


def parse_md_snapshot(snapshot):
    def selected(key):
        value = snapshot[key]
        if not isinstance(value, str) or not value or len(value) > 128:
            raise ValueError('invalid MD attribute')
        return value
    def integer(key, minimum, maximum):
        value = selected(key)
        if not re.fullmatch(r'[0-9]{1,16}', value) or not minimum <= int(value) <= maximum:
            raise ValueError('MD count outside bound')
        return int(value)
    level = selected('level')
    # Redundant levels only: raid0 and linear arrays have no degraded count.
    if level not in REDUNDANT_LEVELS:
        raise ValueError('only redundant Linux MD levels are supported')
    count = integer('raid_disks', 1, MAX_MEMBERS)
    degraded = integer('degraded', 0, count)
    members = []
    seen = set()
    for member in snapshot['members']:
        name = member['device']
        if len(members) >= MAX_MEMBERS or not isinstance(name, str) or not MEMBER_NAME.fullmatch(name):
            raise ValueError('invalid MD member device')
        if name in seen:
            raise ValueError('duplicate MD member')
        seen.add(name)
        member_state = member['state'].split(',')
        if len(member_state) > 12 or any(not re.fullmatch(r'[a-z_]{1,128}', s) for s in member_state):
            raise ValueError('invalid MD member state')
        # Slots follow array geometry, not enumeration order: one array can list
        # slot 1 before slot 0. Spare, faulty and removed members report `none`.
        slot = member['slot']
        if slot != 'none' and (not re.fullmatch(r'[0-9]{1,3}', slot) or int(slot) >= MAX_MEMBERS):
            raise ValueError('invalid MD member slot')
        if not re.fullmatch(r'[0-9]{1,16}', member['errors']) or int(member['errors']) > 9007199254740991:
            raise ValueError('MD error count outside bound')
        members.append({'device': '/dev/' + name, 'states': member_state,
                        'slot': slot, 'read_errors': int(member['errors'])})
    return {'scope': 'linux_md_reported',
            'source': 'linux_sysfs_md', 'level': level, 'array_state': selected('array_state'),
            'raid_disks': count, 'degraded_members': degraded,
            'sync_action': selected('sync_action'),
            'members': sorted(members, key=lambda m: m['device'])}


def main():
    request = estus_runtime.request()[0]
    found = DEVICE.fullmatch(request) if isinstance(request, str) else None
    if found is None:
        raise ValueError('device outside MD scope')
    name = found.group(1)
    arrays = parse_mdstat(estus_runtime.read_bytes('/proc/mdstat', maximum=MDSTAT_BOUND).decode('utf-8'))
    if name not in arrays:
        raise FileNotFoundError('MD array is not assembled')
    base = '/sys/class/block/' + name + '/md'
    def text(path):
        return parse_attribute(estus_runtime.read_bytes(path, maximum=256))
    snapshot = {key: text(base + '/' + key)
                for key in ('level', 'raid_disks', 'degraded', 'array_state', 'sync_action')}
    snapshot['members'] = []
    with os.scandir(base) as entries:
        for entry in entries:
            if not entry.name.startswith('dev-'):
                continue
            if len(snapshot['members']) >= MAX_MEMBERS:
                raise estus_runtime.BoundExceeded('too many MD members')
            snapshot['members'].append(dict(device=entry.name[4:],
                **{key: text(entry.path + '/' + key) for key in ('state', 'slot', 'errors')}))
    result = parse_md_snapshot(snapshot)
    result['device'] = '/dev/' + name
    if arrays[name] is not None:
        result['superblock'] = arrays[name]
    result['observed_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    # These are kernel observations across files, not atomic or physical-media health proof.
    estus_runtime.emit(result)


if __name__ == "__main__":
    main()
