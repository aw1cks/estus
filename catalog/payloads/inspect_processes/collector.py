import estus_runtime

MAX_LIMIT = 8

def filters(args):
    # Every input is optional: no uid matches every owner, no name_contains
    # every name, and no limit means the maximum.
    args = {key: value for key, value in args.items() if value is not None}
    return args.get('uid'), args.get('name_contains', ''), args.get('limit', MAX_LIMIT)

def wanted(row, uid, needle):
    return (uid is None or row['uid'] == uid) and needle in row['name']

def main():
    import os, json, re, signal, platform, datetime, errno
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError('observation deadline')))
    signal.alarm(12)
    if platform.system() != 'Linux':
        raise ValueError('Linux required')
    uid,needle,limit=filters(estus_runtime.request()[0])
    MAX = 9007199254740991
    def number(value):
        value = int(value)
        if not 0 <= value <= MAX: raise ValueError('integer outside projection bound')
        return value
    def read(path, bound=65536, directory=None):
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC, dir_fd=directory)
        with os.fdopen(fd, 'rb') as stream: data = stream.read(bound + 1)
        if len(data) > bound: raise ValueError('source exceeds read bound')
        return data.decode('utf-8', 'strict')
    def bounded(value, maximum=256):
        if len(value) > maximum: raise ValueError('string exceeds projection bound')
        return value
    def emit(value):
        value['observed_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='microseconds')
        data = json.dumps(value, separators=(',', ':'), allow_nan=False)
        if len(data.encode()) > 4096: raise ValueError('output exceeds bound')
        print(data)

    boot=read('/proc/sys/kernel/random/boot_id',128).strip()
    if not re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}',boot): raise ValueError('invalid boot identity')
    def stat(directory):
        data=read('stat',8192,directory)
        end=data.rfind(') ')
        if end < 0: raise ValueError('invalid process stat')
        fields=data[end+2:].split()
        if len(fields)<22: raise ValueError('short process stat')
        return {'pid':number(data.split(' ',1)[0]),'name':bounded(data[data.index('(')+1:end],256),'state':bounded(fields[0],1),'ppid':number(fields[1]),'start_ticks':number(fields[19]),'user_ticks':number(fields[11]),'system_ticks':number(fields[12]),'virtual_bytes':number(fields[20]),'resident_pages':number(fields[21]),'boot_id':boot}

    rows=[]; skipped=0; scanned=0; truncated=False
    with os.scandir('/proc') as entries:
        for entry in entries:
            if not entry.name.isdecimal(): continue
            scanned+=1
            if scanned>4096: truncated=True; break
            directory=None
            try:
                directory=os.open('/proc/'+entry.name,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
                row=stat(directory)
                status=read('status',65536,directory)
                match=re.search(r'^Uid:\s+([0-9]+)',status,re.M)
                if not match: raise ValueError('missing process owner')
                row['uid']=number(match[1])
                if stat(directory)['start_ticks'] != row['start_ticks']: skipped+=1; continue
                if not wanted(row,uid,needle): continue
                if len(rows)==limit: truncated=True; break
                rows.append(row)
            except OSError as error:
                if error.errno not in (errno.ENOENT,errno.ESRCH,errno.EACCES,errno.EPERM): raise
                skipped+=1
            finally:
                if directory is not None: os.close(directory)
    emit({'processes':rows,'scanned':min(scanned,4096),'skipped':skipped,'truncated':truncated,'clock_ticks_per_second':number(os.sysconf('SC_CLK_TCK')),'page_size_bytes':number(os.sysconf('SC_PAGE_SIZE'))})



if __name__ == "__main__":
    main()
