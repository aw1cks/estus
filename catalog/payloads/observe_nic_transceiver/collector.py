import datetime
import json
import math
import os
import re
import struct
import sys

import estus_runtime

# Decodes the module EEPROM from `ethtool -m <interface> hex on` itself. `ethtool --json -m`
# is absent in ethtool 6.2/6.11, appends text after the JSON array for SFP+ in 6.15 and
# repeats keys for QSFP28 in 6.15, so its output is never parsed.

SOURCE = 'ethtool -m hex on; SFF-8472/SFF-8636 EEPROM decoded by the collector'
INTERFACE_PATTERN = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}')
DRIVER_PATTERN = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,31}')
ROW_PATTERN = re.compile(r'0x([0-9a-f]{4}):\s+([0-9a-f]{2}(?: [0-9a-f]{2})*)')
MAX_DUMP_BYTES = 4096
MAX_OUTPUT_BYTES = 65536
PROJECTION_BOUND = 4096

SFP_IDENTIFIERS = {0x03: 'SFP/SFP+/SFP28'}
QSFP_IDENTIFIERS = {0x0c: 'QSFP', 0x0d: 'QSFP+', 0x11: 'QSFP28'}
# Identity-only: the layouts behind these codes are not decoded here.
OTHER_IDENTIFIERS = {
    0x02: 'module soldered to motherboard',
    0x18: 'QSFP-DD (CMIS)',
    0x19: 'OSFP (CMIS)',
    0x1e: 'QSFP+ or later (CMIS)',
}
CONNECTORS = {
    0x01: 'SC', 0x07: 'LC', 0x0b: 'optical pigtail', 0x0c: 'MPO 1x12', 0x0d: 'MPO 2x16',
    0x21: 'copper pigtail', 0x22: 'RJ45', 0x23: 'no separable connector',
}


def parse_dump(text):
    """The EEPROM bytes of an `ethtool -m <interface> hex on` listing."""
    if not isinstance(text, str) or len(text) > MAX_OUTPUT_BYTES:
        raise estus_runtime.BoundExceeded('module dump exceeded bound')
    data = bytearray()
    short_row = False
    for line in text.splitlines():
        fields = line.split()
        if not fields or fields in (['Offset', 'Values'], ['------', '------']):
            continue
        match = ROW_PATTERN.fullmatch(line.strip())
        if match is None or short_row or int(match.group(1), 16) != len(data):
            raise ValueError('malformed module dump')
        row = bytes.fromhex(match.group(2).replace(' ', ''))
        short_row = len(row) < 16
        data += row
        if len(data) > MAX_DUMP_BYTES:
            raise estus_runtime.BoundExceeded('module dump exceeded bound')
    if len(data) < 128:
        raise ValueError('module dump too short')
    return bytes(data)


def text_field(data, start, length):
    raw = data[start:start + length].rstrip(b' \x00')
    return ''.join(chr(b) if 0x20 <= b < 0x7f else '?' for b in raw)


def u16(data, offset):
    return (data[offset] << 8) | data[offset + 1]


def s16(data, offset):
    value = u16(data, offset)
    return value - 0x10000 if value & 0x8000 else value


def checksum_state(data, first, last, stored):
    return 'ok' if sum(data[first:last]) & 0xff == data[stored] else 'mismatch'


def in_range(value, low, high):
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value if low <= value <= high else None


def sfp_dom(data):
    """SFF-8472 page A2 live readings; implausible ones are left out for the caller to name."""
    diag = data[92]
    page = data[256:512]
    raw = {
        'temp': s16(page, 96), 'vcc': u16(page, 98), 'bias': u16(page, 100),
        'tx': u16(page, 102), 'rx': u16(page, 104),
    }
    if diag & 0x10 and not diag & 0x20:
        def slope(offset):
            return u16(page, offset) / 256.0

        def offset_of(offset):
            return s16(page, offset)

        rx4, rx3, rx2, rx1, rx0 = struct.unpack('>5f', bytes(page[56:76]))
        rx = float(raw['rx'])
        raw = {
            'temp': slope(84) * raw['temp'] + offset_of(86),
            'vcc': slope(88) * raw['vcc'] + offset_of(90),
            'bias': slope(76) * raw['bias'] + offset_of(78),
            'tx': slope(80) * raw['tx'] + offset_of(82),
            'rx': rx4 * rx ** 4 + rx3 * rx ** 3 + rx2 * rx ** 2 + rx1 * rx + rx0,
        }
    readings = {
        'temperature_c': in_range(round(raw['temp'] / 256.0, 4), -128, 127.996),
        'voltage_v': in_range(round(raw['vcc'] / 10000.0, 4), 0, 6.5535),
        'tx_bias_ma': in_range(round(raw['bias'] / 500.0, 3), 0, 131.07),
        'tx_power_mw': in_range(round(raw['tx'] / 10000.0, 4), 0, 6.5535),
        'rx_power_mw': in_range(round(raw['rx'] / 10000.0, 4), 0, 6.5535),
    }
    # One optical lane, reported as a list like the multi-lane QSFP readings.
    for key in ('tx_bias_ma', 'tx_power_mw', 'rx_power_mw'):
        if readings[key] is not None:
            readings[key] = [readings[key]]
    return readings, 'average' if diag & 0x08 else 'oma'


def qsfp_dom(data):
    """SFF-8636 lower-page live readings for the four lanes."""
    readings = {
        'temperature_c': in_range(round(s16(data, 22) / 256.0, 4), -128, 127.996),
        'voltage_v': in_range(round(u16(data, 26) / 10000.0, 4), 0, 6.5535),
        'tx_bias_ma': [round(u16(data, 42 + 2 * lane) / 500.0, 3) for lane in range(4)],
        'rx_power_mw': [round(u16(data, 34 + 2 * lane) / 10000.0, 4) for lane in range(4)],
    }
    if data[220] & 0x04:
        readings['tx_power_mw'] = [round(u16(data, 50 + 2 * lane) / 10000.0, 4) for lane in range(4)]
    return readings, 'average' if data[220] & 0x08 else 'oma'


def vendor_block(data, name, oui, part, revision, serial, date):
    return {
        'name': text_field(data, *name),
        'oui': ':'.join('%02x' % b for b in data[oui:oui + 3]),
        'part': text_field(data, *part),
        'revision': text_field(data, *revision),
        'serial': text_field(data, *serial),
        'date_code': text_field(data, *date),
    }


def diagnostics_block(supported, readings=None, rx_kind=None):
    block = {'supported': supported}
    if readings is not None:
        missing = sorted(key for key, value in readings.items() if value is None)
        block.update((key, value) for key, value in readings.items() if value is not None)
        block['rx_power_kind'] = rx_kind
        if missing:
            block['unavailable'] = missing
    return block


def decode_sfp(data):
    if len(data) < 96:
        raise ValueError('SFF-8472 base page truncated')
    result = {
        'decoded': True,
        'connector': CONNECTORS.get(data[2], '0x%02x' % data[2]),
        'vendor': vendor_block(data, (20, 16), 37, (40, 16), (56, 4), (68, 16), (84, 8)),
        'checksums': {
            'base': checksum_state(data, 0, 63, 63),
            'extended': checksum_state(data, 64, 95, 95),
        },
    }
    nominal = {}
    rate = data[66] * 250 if data[12] == 0xff else data[12] * 100
    if rate:
        nominal['bitrate_mbd'] = rate
    # Cable assemblies keep compliance codes where an optical module keeps its wavelength.
    if not data[8] & 0x0c and u16(data, 60):
        nominal['wavelength_nm'] = u16(data, 60)
    result['nominal'] = nominal
    diag = data[92]
    if bool(diag & 0x40) and not diag & 0x04 and len(data) >= 512:
        result['checksums']['diagnostics'] = checksum_state(data, 256, 351, 351)
        readings, rx_kind = sfp_dom(data)
        result['diagnostics'] = diagnostics_block(True, readings, rx_kind)
    else:
        result['diagnostics'] = diagnostics_block(False)
    return result


def decode_qsfp(data):
    if len(data) < 224:
        raise ValueError('SFF-8636 upper page 00h truncated')
    result = {
        'decoded': True,
        'connector': CONNECTORS.get(data[130], '0x%02x' % data[130]),
        'vendor': vendor_block(data, (148, 16), 165, (168, 16), (184, 2), (196, 16), (212, 8)),
        'checksums': {
            'base': checksum_state(data, 128, 191, 191),
            'extended': checksum_state(data, 192, 223, 223),
        },
    }
    # Byte 140 reads 0xff on 25G-per-lane modules and byte 222 is not trustworthy across vendors,
    # so no nominal rate is reported for SFF-8636.
    nominal = {'unavailable': ['bitrate_mbd']}
    optical = data[147] >> 4 < 0x0a
    wavelength = u16(data, 186) * 0.05
    if optical and wavelength:
        nominal['wavelength_nm'] = round(wavelength, 2)
    result['nominal'] = nominal
    # Passive copper has no monitors; its lower-page readings are not measurements.
    if optical:
        readings, rx_kind = qsfp_dom(data)
        result['diagnostics'] = diagnostics_block(True, readings, rx_kind)
    else:
        result['diagnostics'] = diagnostics_block(False)
    return result


def decode_module(data):
    """Identity and live diagnostics of one module; unknown layouts stay undecoded."""
    identifier = data[0]
    if identifier in SFP_IDENTIFIERS:
        result = decode_sfp(data)
        name = SFP_IDENTIFIERS[identifier]
    elif identifier in QSFP_IDENTIFIERS:
        result = decode_qsfp(data)
        name = QSFP_IDENTIFIERS[identifier]
    else:
        result = {'decoded': False, 'header_hex': data[:16].hex()}
        name = OTHER_IDENTIFIERS.get(identifier, 'unrecognised')
    result['identifier'] = identifier
    result['identifier_name'] = name
    return result


def decode_dump(text):
    return decode_module(parse_dump(text))


def failure_code(text):
    lowered = text.lower()
    if 'operation not permitted' in lowered:
        return 'permission_denied'
    if 'not supported' in lowered:
        return 'unsupported_platform'
    if 'no such device' in lowered:
        return 'target_not_found'
    return 'dependency_unavailable'


def fail(code):
    print(json.dumps({'estus_error': {'code': code}}))
    sys.exit(1)


def driver_name(interface):
    link = '/sys/class/net/' + interface + '/device/driver'
    if not os.path.islink(link):
        return None
    name = os.path.basename(os.path.realpath(link))
    return name if DRIVER_PATTERN.fullmatch(name) else None


def main():
    interface = estus_runtime.request()[0]
    if not isinstance(interface, str) or INTERFACE_PATTERN.fullmatch(interface) is None:
        raise ValueError('invalid interface selector')
    if not os.path.isdir('/sys/class/net/' + interface):
        fail('target_not_found')
    executable = os.environ.get('ESTUS_EXEC_ETHTOOL')
    if not executable:
        fail('dependency_unavailable')
    try:
        observed = estus_runtime.run_bounded(
            [executable, '-m', interface, 'hex', 'on'],
            timeout=10, max_bytes=MAX_OUTPUT_BYTES, accepted=None)
        if observed['timed_out']:
            fail('timeout')
        if observed['returncode'] != 0:
            fail(failure_code(observed['stderr'] + observed['stdout']))
        data = parse_dump(observed['stdout'])
    except estus_runtime.BoundExceeded:
        fail('output_bound_exceeded')
    except ValueError:
        fail('policy_violation')
    result = decode_module(data)
    result['interface'] = interface
    result['source'] = SOURCE
    result['observed_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
    driver = driver_name(interface)
    if driver is not None:
        result['driver'] = driver
    estus_runtime.emit(result, PROJECTION_BOUND)


if __name__ == '__main__':
    main()
