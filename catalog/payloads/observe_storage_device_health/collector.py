import datetime, os, re, selectors, signal, subprocess, time
import estus_runtime

DEVICE = re.compile(r'/dev/nvme([0-9]{1,4})')
COUNTER_NAMES = ['data_units_read', 'data_units_written', 'host_read_commands',
                 'host_write_commands', 'controller_busy_minutes', 'power_cycles',
                 'power_on_hours', 'unsafe_shutdowns', 'media_errors', 'error_log_entries']
SENSOR_SLOTS = 8


def parse_attribute(raw):
    # sysfs model/firmware_rev are fixed-width NVMe Identify strings padded with spaces.
    if len(raw) > 256:
        raise ValueError('controller attribute exceeds bound')
    value = raw.decode('ascii').strip()
    if not value or len(value) > 128 or not value.isprintable():
        raise ValueError('invalid controller attribute')
    return value


def parse_smart_log(data):
    """Decode the 512-byte SMART / Health log page (log id 02h).

    The binary page is the stable contract: nvme-cli JSON key names and the set of
    fields differ between 2.4, 2.11 and 2.13. Counters are 128-bit little-endian and
    are published as decimal strings so no JSON consumer rounds them above 2^53.
    Temperatures are Kelvin on the wire; Celsius is the derived whole-degree value.
    """
    if len(data) != 512:
        raise ValueError('unexpected NVMe SMART log length')
    counters = {name: str(int.from_bytes(data[32 + 16*i:48 + 16*i], 'little'))
                for i, name in enumerate(COUNTER_NAMES)}
    result = {'critical_warning': data[0], 'available_spare_percent': data[3],
              'spare_threshold_percent': data[4], 'percentage_used': data[5],
              'counters': counters, 'unavailable': []}
    temperature = {'warning_minutes': int.from_bytes(data[192:196], 'little'),
                   'critical_minutes': int.from_bytes(data[196:200], 'little')}
    composite = int.from_bytes(data[1:3], 'little')
    if composite == 0:
        result['unavailable'].append('temperature_kelvin')
    else:
        temperature['kelvin'] = composite
        temperature['celsius'] = composite - 273
    # The number of implemented sensors varies by drive (3 and 4 on the reviewed
    # hardware); unimplemented slots read 0 and are omitted.
    sensors = []
    for i in range(SENSOR_SLOTS):
        kelvin = int.from_bytes(data[200 + 2*i:202 + 2*i], 'little')
        if kelvin:
            sensors.append({'sensor': i + 1, 'kelvin': kelvin, 'celsius': kelvin - 273})
    temperature['sensors'] = sensors
    result['temperature'] = temperature
    return result


def read_smart_log(device):
    # Opening the node first separates a permission failure (device nodes are 0600
    # root) from a missing controller before nvme-cli runs.
    os.close(os.open(device, os.O_RDONLY))
    # The SMART log is a raw 512-byte binary structure, so this is the one collector that
    # cannot use run_bounded (strict UTF-8 stdout). Supervision still matches it: own
    # session, deadline killpg, bounded streams, classified timeout.
    process = subprocess.Popen([os.environ['ESTUS_EXEC_NVME'], 'smart-log', device, '--raw-binary'],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               env={'PATH': '/usr/bin', 'LC_ALL': 'C'}, stdin=subprocess.DEVNULL,
                               start_new_session=True)
    streams = selectors.DefaultSelector()
    buffers = {'out': bytearray(), 'err': bytearray()}
    deadline = time.monotonic() + 8
    try:
        for stream, label in ((process.stdout, 'out'), (process.stderr, 'err')):
            os.set_blocking(stream.fileno(), False)
            streams.register(stream, selectors.EVENT_READ, label)
        while streams.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('NVMe SMART request timed out')
            for key, _ in streams.select(remaining):
                chunk = os.read(key.fileobj.fileno(), 1024)
                if not chunk:
                    streams.unregister(key.fileobj)
                    continue
                if key.data == 'out':
                    buffers['out'].extend(chunk)
                    if len(buffers['out']) > 512:
                        raise estus_runtime.BoundExceeded('NVMe output exceeds bound')
                elif len(buffers['err']) < 4096:
                    # nvme-cli prints its whole usage text on failure; keep the head only.
                    buffers['err'].extend(chunk[:4096 - len(buffers['err'])])
        rc = process.wait(timeout=max(0.001, deadline - time.monotonic()))
        if rc != 0:
            if b'Permission denied' in buffers['err']:
                raise PermissionError('NVMe SMART log requires root')
            raise estus_runtime.CommandFailed(
                'NVMe SMART request failed with status ' + str(rc))
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        streams.close()
        process.stdout.close()
        process.stderr.close()
    return bytes(buffers['out'])


def main():
    request = estus_runtime.request()[0]
    found = DEVICE.fullmatch(request) if isinstance(request, str) else None
    if found is None:
        raise ValueError('device outside NVMe controller scope')
    base = '/sys/class/nvme/nvme' + found.group(1) + '/'
    def attribute(name, optional=False):
        raw = estus_runtime.read_bytes(base + name, maximum=256, optional=optional)
        return None if raw is None else parse_attribute(raw)
    # The serial number is deliberately never read or published.
    model = attribute('model')
    firmware = attribute('firmware_rev', optional=True)
    controller_state = attribute('state')
    result = parse_smart_log(read_smart_log(request))
    result.update(device=request, scope='nvme_controller_reported',
                  source='nvme_smart_log_02', model=model, controller_state=controller_state,
                  observed_at=datetime.datetime.now(datetime.timezone.utc).isoformat())
    if firmware is not None:
        result['firmware_revision'] = firmware
    # Report device values verbatim. A zero warning is not a physical-media health guarantee.
    estus_runtime.emit(result)


if __name__ == "__main__":
    main()
