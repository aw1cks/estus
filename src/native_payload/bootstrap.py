"""Packaged stdin-only payload protocol. Never imports caller data as code."""
import base64
import hashlib
import importlib.util
import json
import os
import re
import selectors
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time

MAX_JSON = 262144
MAX_SOURCE = 4194304
# Shared modules shipped beside a collector (see `libraries` in the spec). The
# controller sends at most this many bytes in at most this many modules; both
# the bootstrap and the collector harness refuse more.
MAX_LIBRARY_BYTES = 1048576
MAX_LIBRARY_MODULES = 8
LIBRARY_NAME_PATTERN = r'estus_[a-z0-9_]{1,56}'
# Hard bound on any deadline the target accepts. The controller enforces the
# configured `[limits].max_timeout_secs` (itself capped at this value) and sends
# the real remaining budget; the target only refuses implausible values.
MAX_TIMEOUT = 86400

COLLECTOR_RUNTIME = "MAX_TIMEOUT = " + str(MAX_TIMEOUT) + "\n" + r"""
def _exact(stream, count):
    data = stream.read(count)
    if len(data) != count:
        raise ValueError('truncated collector frame')
    return data

class BoundExceeded(ValueError):
    # A source, subprocess output or projection outgrew its safety bound:
    # the target's data, not the caller's input.
    pass

def _make_runtime(request_values, mark_fd=None):
    mod = types.ModuleType('estus_runtime')

    def request():
        return list(request_values)
    def read_bytes(path, maximum=4096, optional=False):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            if optional:
                return None
            raise
        # procfs and sysfs return at most about a page per read, so one read
        # would silently cut a long file such as /proc/self/mounts.
        chunks = []
        size = 0
        try:
            while size <= maximum:
                chunk = os.read(fd, maximum + 1 - size)
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
        finally:
            os.close(fd)
        if size > maximum:
            raise BoundExceeded('source exceeds bound')
        return b''.join(chunks)

    def check_text(value, maximum=4096):
        if not isinstance(value, str) or len(value) > maximum or '\x00' in value:
            raise BoundExceeded('invalid or oversized source string')
        return value

    class CommandFailed(RuntimeError):
        # Utility ran but reported failure: a dependency problem, not caller input.
        pass

    def allowed(value, allowlist):
        if not isinstance(allowlist, list) or not allowlist:
            return False
        if not isinstance(value, str) or not value:
            return False
        return '*' in allowlist or value in allowlist

    def boot_id():
        raw = read_bytes('/proc/sys/kernel/random/boot_id', 128).decode('ascii').strip()
        if not re.fullmatch(r'[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}', raw):
            raise ValueError('invalid boot_id')
        return raw

    def emit(value, maximum=4096):
        raw = json.dumps(value, separators=(',', ':'), allow_nan=False)
        if len(raw.encode('utf-8')) > maximum:
            raise BoundExceeded('projection bound exceeded')
        print(raw)

    mutation = {'started': False}

    def mutation_started():
        # A change collector calls this immediately before its first command that
        # can alter the host (checks and before-state reads come first). The mark
        # travels over a dedicated pipe to the bootstrap, so it survives any
        # later failure, kill or timeout; if it cannot be recorded the collector
        # fails here, before anything changed. After the mark a failure is an
        # uncertain outcome for the controller, not a known one.
        if not mutation['started']:
            if mark_fd is not None:
                os.write(mark_fd, b'1')
            mutation['started'] = True

    def receipt(value, maximum=4096):
        # A change collector's last step: the change already happened, so an
        # oversized receipt is shortened, never turned into a failure. The
        # longest string is cut (marked) or the longest list halved until the
        # receipt fits; `receipt_truncated` records that this happened.
        marker = '...[truncated]'

        def size(item):
            return len(json.dumps(item, separators=(',', ':'), allow_nan=False).encode('utf-8'))

        def largest(container):
            best = None
            items = container.items() if isinstance(container, dict) else enumerate(container)
            for key, item in items:
                if isinstance(item, str) and len(item) > 2 * len(marker):
                    candidate = (size(item), container, key)
                elif isinstance(item, list) and len(item) > 1:
                    candidate = (size(item), container, key)
                elif isinstance(item, (dict, list)):
                    candidate = largest(item)
                else:
                    candidate = None
                if candidate is not None and (best is None or candidate[0] > best[0]):
                    best = candidate
            return best

        # Room for the flag is reserved only once shrinking is needed at all.
        flag = ',"receipt_truncated":true'
        limit = maximum - (len(flag) if isinstance(value, dict) else 0)
        truncated = False
        while isinstance(value, (dict, list)) and size(value) > (limit if truncated else maximum):
            target = largest(value)
            if target is None:
                break
            _, container, key = target
            item = container[key]
            if isinstance(item, str):
                container[key] = item[:len(item) // 2] + marker
            else:
                container[key] = item[:len(item) // 2]
            truncated = True
        if truncated and isinstance(value, dict):
            value['receipt_truncated'] = True
        print(json.dumps(value, separators=(',', ':'), allow_nan=False))

    def run_bounded(argv, timeout=15, max_bytes=262144, accepted=(0,), env=None):
        # One bounded-subprocess implementation: session leader, deadline killpg,
        # both streams bounded, strict UTF-8 stdout, classified failures.
        if not isinstance(argv, (list, tuple)) or not argv:
            raise ValueError('invalid argv')
        # Only the program must be non-empty; an empty later argument is a real
        # value (`bootctl set-oneshot ""` clears the override).
        if not argv[0] or any(not isinstance(value, str) or '\x00' in value for value in argv):
            raise ValueError('invalid argv entry')
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not 0 < timeout <= MAX_TIMEOUT:
            raise ValueError('invalid timeout')
        if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or not 0 < max_bytes <= 16777216:
            raise ValueError('invalid output bound')
        if accepted is not None and not isinstance(accepted, (list, tuple)):
            raise ValueError('invalid accepted statuses')
        if env is not None and not isinstance(env, dict):
            raise ValueError('invalid environment')
        child_env = dict(os.environ) if env is not None else None
        if child_env is not None:
            child_env.update(env)
        fsize_cap = max(262144, max_bytes + 65536)
        def _limits():
            os.setsid()
            resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_cap, fsize_cap))
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            proc = subprocess.Popen(
                list(argv),
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                preexec_fn=_limits,
                close_fds=True,
                env=child_env,
            )
            timed_out = False
            try:
                rc = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                rc = proc.wait()
            out.seek(0)
            err.seek(0)
            data = out.read(max_bytes + 1)
            errors = err.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise BoundExceeded('subprocess output exceeds bound')
            if len(errors) > max_bytes:
                errors = errors[:max_bytes]
            stdout = data.decode('utf-8', 'strict')
            stderr = errors.decode('utf-8', 'replace')
        # accepted=None is the capture contract: mutation receipts need the raw
        # returncode and timed_out to report an uncertain outcome instead of failing.
        if accepted is not None:
            if timed_out:
                raise TimeoutError('subprocess deadline exceeded')
            if rc not in accepted:
                raise CommandFailed(
                    'subprocess failed with exit ' + str(rc) + ': ' + stderr.strip()[:1024])
        return {'returncode': rc, 'timed_out': timed_out, 'stdout': stdout, 'stderr': stderr}

    def run_or_exit(argv, timeout=15, max_bytes=262144, accepted=(0,)):
        # Published collectors report a closed estus_error document instead of a traceback.
        try:
            return run_bounded(argv, timeout=timeout, max_bytes=max_bytes, accepted=accepted)
        except TimeoutError:
            code = 'timeout'
        except CommandFailed:
            code = 'dependency_unavailable'
        except BoundExceeded:
            code = 'output_bound_exceeded'
        except ValueError:
            code = 'policy_violation'
        print(json.dumps({'estus_error': {'code': code}}, separators=(',', ':')))
        sys.exit(1)

    mod.request = request
    mod.BoundExceeded = BoundExceeded
    mod.read = read_bytes
    mod.read_bytes = read_bytes
    mod.check_text = check_text
    mod.allowed = allowed
    mod.boot_id = boot_id
    mod.emit = emit
    mod.receipt = receipt
    mod.mutation_started = mutation_started
    mod.CommandFailed = CommandFailed
    mod.run_bounded = run_bounded
    mod.run_or_exit = run_or_exit
    return mod
"""
COLLECTOR_HARNESS = (
    "import json, os, re, resource, signal, struct, subprocess, sys, tempfile, types\n"
    "FRAME_MAGIC = b'ESTUSCL1'\n"
    "MAX_REQUEST = 65536\n"
    "MAX_LIBRARY_BYTES = " + str(MAX_LIBRARY_BYTES) + "\n"
    "MAX_LIBRARY_MODULES = " + str(MAX_LIBRARY_MODULES) + "\n"
    "LIBRARY_NAME = re.compile(" + repr(LIBRARY_NAME_PATTERN) + ")\n"
    + COLLECTOR_RUNTIME
    + r"""_mark_fd = int(sys.argv[1]) if len(sys.argv) > 1 else None
_header = _exact(sys.stdin.buffer, 20)
if _header[:8] != FRAME_MAGIC:
    raise ValueError('collector frame')
_source_len, _request_len, _module_count = struct.unpack('!III', _header[8:])
if not 0 < _source_len <= 4194304 or _request_len > MAX_REQUEST or _module_count > MAX_LIBRARY_MODULES:
    raise ValueError('collector frame bounds')
_source = _exact(sys.stdin.buffer, _source_len)
_request_raw = _exact(sys.stdin.buffer, _request_len)
_modules = []
_module_bytes = 0
for _index in range(_module_count):
    _name_len, _code_len = struct.unpack('!HI', _exact(sys.stdin.buffer, 6))
    _module_bytes += _code_len
    if not 0 < _name_len <= 64 or _module_bytes > MAX_LIBRARY_BYTES:
        raise ValueError('collector library bounds')
    _name = _exact(sys.stdin.buffer, _name_len).decode('ascii', 'strict')
    if (not LIBRARY_NAME.fullmatch(_name) or _name == 'estus_runtime'
            or any(_seen == _name for _seen, _ in _modules)):
        raise ValueError('collector library name')
    _modules.append((_name, _exact(sys.stdin.buffer, _code_len)))
if sys.stdin.buffer.read(1):
    raise ValueError('trailing collector frame')
sys.stdin.close()
_request = json.loads(_request_raw.decode('utf-8', 'strict')) if _request_raw else []
if not isinstance(_request, list) or len(_request) > 64:
    raise ValueError('invalid collector request')
sys.modules['estus_runtime'] = _make_runtime(_request, _mark_fd)
# Shared modules are installed in order, so a later one may import an earlier
# one by name; the collector then imports them like any other module.
for _name, _code in _modules:
    _module = types.ModuleType(_name)
    sys.modules[_name] = _module
    exec(compile(_code, '<estus_library:' + _name + '>', 'exec'), _module.__dict__)
sys.argv = ['-']
exec(compile(_source, '<estus_collector>', 'exec'), {'__name__': '__main__'})
"""
)
ANSIBALLZ_HARNESS = r"""import datetime, json, os, shutil, sys, tempfile
payload = json.loads(sys.stdin.buffer.read().decode('utf-8'))
sys.stdin = open(os.devnull, 'r')
tmpdir = os.path.realpath(tempfile.mkdtemp(prefix='estus_abz_'))
try:
    os.chmod(tmpdir, 0o700)
    params = payload['params']
    params['ANSIBLE_MODULE_ARGS']['_ansible_tmpdir'] = tmpdir
    ns = {}
    exec(compile(payload['wrapper'], 'ansiballz_wrapper.py', 'exec'), ns)
    ns['_ansiballz_main'](
        zip_data=payload['zip_data'],
        ansible_module=payload['ansible_module'],
        module_fqn=payload['module_fqn'],
        params=json.dumps(params),
        profile=payload['profile'],
        date_time=datetime.datetime(2026, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc),
        extensions={},
        rlimit_nofile=0,
    )
finally:
    shutil.rmtree(tmpdir, ignore_errors=True)
"""

def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('duplicate key')
        result[key] = value
    return result

def loads(raw):
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite')))

def exact(n):
    data = sys.stdin.buffer.read(n)
    if len(data) != n:
        raise ValueError('truncated frame')
    return data

ALLOWED_EXEC_DIRS = ('/usr/sbin', '/usr/bin', '/sbin', '/bin', '/usr/lib/systemd')

def normalize_exec_name(name):
    if not isinstance(name, str) or not name or len(name) > 64:
        raise ValueError('invalid executable name')
    for ch in name:
        if not (('a' <= ch <= 'z') or ('A' <= ch <= 'Z') or ('0' <= ch <= '9') or ch in ('_', '-')):
            raise ValueError('invalid executable name')
    return name.upper().replace('-', '_')

class Prerequisite(Exception):
    """A declared target prerequisite is absent; the collector must not run."""
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason

def check_requirements(requirements):
    """Verify declared prerequisites immediately before dispatch.

    Nothing is cached: the collector source is re-shipped on every call, so the
    only useful question is whether this interpreter can run it right now.
    Returns the selected executable paths collectors consume via ESTUS_EXEC_*.
    """
    if list(sys.version_info[:2]) < requirements['python_min']:
        raise Prerequisite('unsupported_platform')
    for module in requirements['modules']:
        if module == 'estus_runtime':
            continue
        if importlib.util.find_spec(module) is None:
            raise Prerequisite('dependency_unavailable')
    for program in requirements['executables']:
        if not shutil.which(program):
            raise Prerequisite('dependency_unavailable')
    candidates_map = requirements.get('executable_candidates') or {}
    if not isinstance(candidates_map, dict) or len(candidates_map) > 64:
        raise ValueError('invalid executable_candidates')
    selected_execs = {}
    seen_norm = set()
    for name, candidates in candidates_map.items():
        norm = normalize_exec_name(name)
        if norm in seen_norm:
            raise ValueError('executable candidate normalization collision')
        seen_norm.add(norm)
        if not isinstance(candidates, list) or not (1 <= len(candidates) <= 8):
            raise ValueError('invalid executable candidates list')
        selected = None
        for path in candidates:
            if (not isinstance(path, str) or not path or len(path) > 4096 or '\0' in path
                    or not path.startswith('/') or '..' in path.split('/')
                    or os.path.dirname(path) not in ALLOWED_EXEC_DIRS):
                raise ValueError('invalid executable candidate path')
            if selected is None and os.path.isfile(path) and os.access(path, os.X_OK):
                selected = path
        if selected is None:
            raise Prerequisite('dependency_unavailable')
        selected_execs[norm] = selected
    return selected_execs

class Interrupted(Exception):
    pass

def interrupted(_signal, _frame):
    raise Interrupted()

for interruption_signal in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
    signal.signal(interruption_signal, interrupted)


def classify_stderr_exception(stderr_bytes, stdout_bytes=b''):
    if stdout_bytes:
        try:
            doc = json.loads(stdout_bytes.decode('utf-8', errors='replace'))
            if isinstance(doc, dict) and isinstance(doc.get('msg'), str):
                msg = doc['msg'].lower()
                if any(tok in msg for tok in ('python3-apt', 'python-apt', 'python3-dnf', 'libdnf5', 'could not import python modules', 'no module named')):
                    return 'dependency_unavailable'
                if 'permission denied' in msg or 'operation not permitted' in msg:
                    return 'permission_denied'
                if 'no package' in msg or 'not found' in msg or 'unable to locate package' in msg:
                    return 'target_not_found'
        except Exception:
            pass
    text = stderr_bytes.decode('utf-8', errors='replace')
    for line in reversed(text.splitlines()):
        # Runtime classes print with their module (`__main__.CommandFailed`).
        head = line.strip().split(':', 1)[0].strip().rsplit('.', 1)[-1]
        if head == 'PermissionError':
            return 'permission_denied'
        if head == 'FileNotFoundError':
            return 'target_not_found'
        if head in ('TimeoutError', 'TimeoutExpired'):
            return 'timeout'
        if head == 'BoundExceeded':
            return 'output_bound_exceeded'
        if head == 'ValueError':
            return 'policy_violation'
        if head in ('CommandFailed', 'RuntimeError'):
            return 'dependency_unavailable'
    return None

SAFE_ENV_KEYS = ('PATH', 'HOME', 'USER', 'LOGNAME', 'XDG_RUNTIME_DIR', 'DBUS_SESSION_BUS_ADDRESS')

def build_child_env(selected_execs, utf8_locale=False, call_id=None):
    env = {}
    for key in SAFE_ENV_KEYS:
        if key in os.environ:
            env[key] = os.environ[key]
    env.setdefault('PATH', '/usr/sbin:/usr/bin:/sbin:/bin')
    if utf8_locale:
        env['LC_ALL'] = 'C.UTF-8'
        env['LANG'] = 'C.UTF-8'
        env['DEBIAN_FRONTEND'] = 'noninteractive'
    else:
        env['LC_ALL'] = 'C'
        env['LANG'] = 'C'
    env['TZ'] = 'UTC'
    for norm, selected_path in selected_execs.items():
        env['ESTUS_EXEC_' + norm] = selected_path
    if call_id is not None:
        env['ESTUS_CALL_ID'] = call_id
    return env

CALL_ID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
TOOL_NAME = re.compile(r'[A-Za-z0-9_.-]{1,128}')
JOURNAL_SOCKET = '/run/systemd/journal/socket'

def call_identity(spec):
    """The controller's call id and tool name; both optional.

    The id must be a lowercase UUID so it cannot carry journal fields or shell
    syntax. An unusable tool name is dropped; it is only a label.
    """
    call_id = spec.get('call_id')
    if call_id is None:
        return None, None
    if not isinstance(call_id, str) or not CALL_ID.fullmatch(call_id):
        raise ValueError('call id')
    tool = spec.get('tool')
    if not isinstance(tool, str) or not TOOL_NAME.fullmatch(tool):
        tool = None
    return call_id, tool

def journal_note(call_id, tool):
    """One best-effort entry in the target's journal, so the controller's
    record joins target activity on ESTUS_CALL_ID. Written by the agent's own
    account: a convenience for the operator, not evidence. Silent on any failure."""
    try:
        label = tool or 'unknown'
        lines = ['SYSLOG_IDENTIFIER=estus', 'PRIORITY=6',
                 'MESSAGE=estus %s call %s' % (label, call_id),
                 'ESTUS_CALL_ID=' + call_id, 'ESTUS_TOOL=' + label]
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            sock.settimeout(0.2)
            sock.sendto(('\n'.join(lines) + '\n').encode('ascii'), JOURNAL_SOCKET)
        finally:
            sock.close()
    except Exception:
        pass
MAX_REQUEST = 65536
COLLECTOR_FRAME = b'ESTUSCL1'

def collector_frame(source, request, libraries=()):
    """The harness frame: `ESTUSCL1 | u32 source_len | u32 request_len |
    u32 module_count | source | request`, then per module `u16 name_len |
    u32 code_len | name | code`."""
    raw = json.dumps(request, ensure_ascii=True, allow_nan=False, separators=(',', ':')).encode('utf-8')
    if len(raw) > MAX_REQUEST:
        raise ValueError('request frame bounds')
    parts = [COLLECTOR_FRAME, struct.pack('!III', len(source), len(raw), len(libraries)), source, raw]
    for name, code in libraries:
        encoded = name.encode('ascii')
        parts.append(struct.pack('!HI', len(encoded), len(code)))
        parts.append(encoded)
        parts.append(code)
    return b''.join(parts)

LIBRARY_NAME = re.compile(LIBRARY_NAME_PATTERN)
SHA256_HEX = re.compile(r'[0-9a-f]{64}')

def split_libraries(descriptors, region):
    """Split the frame's source region into (collector source, [(name, bytes)]).

    The collector source comes first, then each module in the order the spec's
    `libraries` lists them. Every module is bound to the digest and length the
    controller declared; nothing is imported on the target's say-so.
    """
    if not isinstance(descriptors, list) or len(descriptors) > MAX_LIBRARY_MODULES:
        raise ValueError('libraries')
    seen = set()
    total = 0
    for entry in descriptors:
        if not isinstance(entry, dict) or set(entry) != {'name', 'sha256', 'len'}:
            raise ValueError('libraries')
        name, digest, length = entry['name'], entry['sha256'], entry['len']
        if (not isinstance(name, str) or not LIBRARY_NAME.fullmatch(name)
                or name == 'estus_runtime' or name in seen
                or not isinstance(digest, str) or not SHA256_HEX.fullmatch(digest)
                or type(length) is not int or length < 0):
            raise ValueError('libraries')
        seen.add(name)
        total += length
        if total > MAX_LIBRARY_BYTES or total > len(region):
            raise ValueError('library bounds')
    cut = len(region) - total
    modules = []
    offset = cut
    for entry in descriptors:
        code = region[offset:offset + entry['len']]
        offset += entry['len']
        if hashlib.sha256(code).hexdigest() != entry['sha256']:
            raise ValueError('library drift')
        modules.append((entry['name'], code))
    return region[:cut], modules

def run():
    if exact(8) != b'ESTUSNP1':
        raise ValueError('protocol')
    n, size = struct.unpack('!II', exact(8))
    if not 0 < n <= MAX_JSON or size > MAX_SOURCE:
        raise ValueError('frame bounds')
    spec = loads(exact(n))
    source = exact(size)
    if sys.stdin.buffer.read(1):
        raise ValueError('trailing frame')
    if spec['schema'] != 1 or spec['operation'] not in ('execute', 'ansiballz'):
        raise ValueError('protocol')
    response = {'schema': 1, 'id': spec['id'], 'phase': 'rejected'}
    try:
        call_id, tool = call_identity(spec)
        try:
            selected_execs = check_requirements(spec['requirements'])
        except Prerequisite as missing:
            # A declared prerequisite is absent, so no collector ran and no
            # mutation can have happened. Report the closed reason, not a traceback.
            response['error_reason'] = missing.reason
            return response, 70
        timeout = spec['timeout']
        limit = spec['output_limit']
        if not 0 < timeout <= MAX_TIMEOUT or not 0 < limit <= 16777216:
            raise ValueError('bounds')
        deadline = time.monotonic() + timeout
        mark_read = mark_write = None
        if spec['operation'] == 'execute':
            source, libraries = split_libraries(spec.get('libraries', []), source)
            if hashlib.sha256(source).hexdigest() != spec['sha256']:
                raise ValueError('source drift')
            request = spec['request']
            if not isinstance(request, list) or len(request) > 64:
                raise ValueError('request')
            try:
                # Typed JSON values travel as-is: a scalar string stays a string.
                encoded_request = json.dumps(
                    request, ensure_ascii=True, allow_nan=False, separators=(',', ':'))
            except (TypeError, ValueError):
                raise ValueError('request') from None
            if len(encoded_request) > MAX_REQUEST or '\0' in encoded_request:
                raise ValueError('request')
            child_env = build_child_env(selected_execs, utf8_locale=False, call_id=call_id)
            stdin_bytes = collector_frame(source, request, libraries)
            # The collector reports "I am about to change the host" over this pipe;
            # it is the only channel it can use that its own stdout cannot forge.
            mark_read, mark_write = os.pipe()
            cmd = [sys.executable, '-I', '-c', COLLECTOR_HARNESS, str(mark_write)]
        else:
            if spec.get('libraries'):
                raise ValueError('libraries')
            wlen = spec['wrapper_len']
            if not isinstance(wlen, int) or wlen <= 0 or wlen > len(source):
                raise ValueError('wrapper bounds')
            wrapper_bytes = source[:wlen]
            zip_bytes = source[wlen:]
            if hashlib.sha256(wrapper_bytes).hexdigest() != spec['wrapper_sha256']:
                raise ValueError('wrapper drift')
            if hashlib.sha256(zip_bytes).hexdigest() != spec['zip_sha256']:
                raise ValueError('archive drift')
            abz_payload = {
                'wrapper': wrapper_bytes.decode('utf-8', 'strict'),
                'zip_data': base64.b64encode(zip_bytes).decode('ascii'),
                'ansible_module': spec['ansible_module'],
                'module_fqn': spec['module_fqn'],
                'profile': spec['serialization_profile'],
                'params': spec['params'],
            }
            stdin_bytes = json.dumps(abz_payload, separators=(',', ':'), allow_nan=False).encode('utf-8')
            child_env = build_child_env(selected_execs, utf8_locale=True, call_id=call_id)
            cmd = [sys.executable, '-I', '-X', 'utf8', '-c', ANSIBALLZ_HARNESS]
        if call_id is not None:
            journal_note(call_id, tool)
        child = subprocess.Popen(cmd, stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=child_env,
                                 start_new_session=True,
                                 pass_fds=() if mark_write is None else (mark_write,))
        if mark_write is not None:
            os.close(mark_write)
            os.set_blocking(mark_read, False)
        response['phase'] = 'started'
        sel = selectors.DefaultSelector()
        for pipe, name in [(child.stdin, 'stdin'), (child.stdout, 'stdout'), (child.stderr, 'stderr')]:
            os.set_blocking(pipe.fileno(), False)
            sel.register(pipe, selectors.EVENT_WRITE if name == 'stdin' else selectors.EVENT_READ, name)
        offset = 0
        output = {'stdout': bytearray(), 'stderr': bytearray()}
        overflow = False
        try:
            while sel.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError()
                for key, _ in sel.select(min(remaining, .1)):
                    pipe, name = key.fileobj, key.data
                    if name == 'stdin':
                        try:
                            offset += os.write(pipe.fileno(), stdin_bytes[offset:offset + 65536])
                        except BrokenPipeError:
                            offset = len(stdin_bytes)
                        if offset == len(stdin_bytes):
                            sel.unregister(pipe)
                            pipe.close()
                    else:
                        chunk = os.read(pipe.fileno(), 65536)
                        if not chunk:
                            sel.unregister(pipe)
                            pipe.close()
                        else:
                            available = max(0, limit - len(output[name]))
                            output[name].extend(chunk[:available])
                            overflow = overflow or len(chunk) > available
            rc = child.wait(timeout=max(.001, deadline - time.monotonic()))
            while True:
                try:
                    os.killpg(child.pid, 0)
                except ProcessLookupError:
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError()
                time.sleep(min(remaining, .05))
            response.update(phase='complete', rc=rc, overflow=overflow)
            if overflow:
                response['output_status'] = 'overflow'
            else:
                try:
                    response['stdout'] = output['stdout'].decode('utf-8', errors='strict')
                    response['output_status'] = 'complete'
                except UnicodeDecodeError:
                    response['output_status'] = 'invalid_utf8'
            if rc != 0 or spec['operation'] == 'ansiballz':
                reason = classify_stderr_exception(output['stderr'], output['stdout'] if not overflow else b'')
                if reason is not None and rc != 0:
                    response['error_reason'] = reason
            return response, 0 if rc == 0 else 1
        finally:
            sel.close()
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            if child.poll() is None:
                child.wait()
            if mark_read is not None:
                # The child is reaped, so a mark it wrote is already in the pipe.
                try:
                    if os.read(mark_read, 1):
                        response['mutation_started'] = True
                except OSError:
                    pass
                os.close(mark_read)
    except (TimeoutError, subprocess.TimeoutExpired):
        response['phase'] = 'timeout'
        return response, 124
    except Interrupted:
        response['phase'] = 'cancelled'
        return response, 125
    except Exception:
        # No exception text or caller/source values cross the protocol boundary.
        return response, 70

if __name__ == '__main__':
    try:
        response, rc = run()
    except Exception:
        response, rc = {'schema': 1, 'phase': 'rejected'}, 70
    sys.stdout.write(json.dumps(response, ensure_ascii=True, allow_nan=False, separators=(',', ':')) + '\n')
    sys.stdout.flush()
    sys.exit(rc)
