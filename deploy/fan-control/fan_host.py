#!/usr/bin/python3
"""Local R710 controller. Run guard, control and auto via the supplied units/SSH rule."""
import base64
from contextlib import contextmanager
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import zlib

ROOT = Path('/run/theaz-fan')
CONFIG = Path('/etc/theaz-fan.json')
HWMON = Path('/sys/class/hwmon')
SPEEDS = range(20, 101, 10)
PERIOD = 8
MAX_AGE = 25
LOG = logging.getLogger('theaz-fan')


def ipmi(*args):
    return subprocess.run(
        ['/usr/bin/ipmitool', '-I', 'open', *args], check=True, timeout=5,
        capture_output=True, text=True, errors='replace',
        env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
    ).stdout


def parse_sensors(output):
    rows = []
    for line in output.splitlines():
        fields = [part.strip() for part in line.split('|')]
        if len(fields) != 10:
            continue
        name, raw, unit, status, _, _, _, upper_warn, upper_crit, upper_nr = fields

        def number(value):
            try:
                parsed = float(value)
                return parsed if math.isfinite(parsed) else None
            except ValueError:
                return None

        value = number(raw)
        kind = {'rpm': 'fan', 'degrees c': 'temperature'}.get(unit.lower(), 'hardware')
        rows.append({
            'id': len(rows) + 1, 'name': name, 'value': value, 'unit': unit,
            'reading': raw, 'kind': kind, 'status': status.lower(),
            'upper_warning': number(upper_warn), 'upper_critical': number(upper_crit),
            'upper_nonrecoverable': number(upper_nr),
        })
    if not rows:
        raise ValueError('No SDR readings')
    return rows


def cpu_temperatures(start_id):
    """Read Intel core/package temperatures when the BMC omits CPU readings."""
    rows = []
    for index, directory in enumerate(sorted(HWMON.glob('hwmon*')), start=1):
        try:
            if (directory / 'name').read_text().strip() != 'coretemp':
                continue
        except OSError:
            continue
        for channel in sorted(directory.glob('temp*_input')):
            stem = channel.name.removesuffix('_input')
            try:
                value = int(channel.read_text()) / 1000
                if not 0 < value <= 125:
                    value = None
            except (OSError, ValueError):
                value = None
            try:
                label = (directory / f'{stem}_label').read_text().strip()
            except OSError:
                label = stem
            rows.append({
                'id': start_id + len(rows), 'name': f'CPU hwmon {index} · {label}',
                'kind': 'temperature', 'source': 'coretemp', 'value': value,
                'reading': 'na' if value is None else str(value), 'unit': 'degrees C',
                'status': 'na' if value is None else 'ok', 'upper_warning': None,
                'upper_critical': None, 'upper_nonrecoverable': None,
            })
    return rows


def health(rows, policy):
    fans = [r for r in rows if r['kind'] == 'fan']
    temps = [r for r in rows if r['kind'] == 'temperature']
    fan_values = [r for r in fans if r['value'] is not None]
    thermal = [r for r in temps if r['value'] is not None]
    required = set(policy['required_temperatures'])
    cpu = [r for r in temps if r.get('source') == 'coretemp']
    minimum_cpu = policy.get('min_coretemp_sensors', 0)
    complete = (bool(fan_values) and bool(thermal)
                and required <= {r['name'] for r in thermal}
                and all(r['value'] is not None for r in temps if r['name'] in required)
                and len(cpu) >= minimum_cpu
                and (not minimum_cpu or all(r['value'] is not None for r in cpu)))
    level = 'ok'
    for row in rows:
        status = row['status']
        severity = ('critical' if status in {'cr', 'nr', 'ucr', 'unr', 'lcr', 'lnr'}
                    else 'warning' if status in {'nc', 'unc', 'lnc'}
                    else 'unknown' if status not in {'ok', '0x0000'} else 'ok')
        if row['kind'] == 'temperature' and row['value'] is not None:
            critical = min(x for x in (policy['critical_c'], row['upper_critical'],
                                        row['upper_nonrecoverable']) if x is not None)
            warning = min(x for x in (policy['warning_c'], row['upper_warning']) if x is not None)
            if row['value'] >= critical:
                severity = 'critical'
            elif row['value'] >= warning and severity != 'critical':
                severity = 'warning'
        if row['kind'] == 'fan' and row['value'] is not None and row['value'] <= 0:
            severity = 'critical'
        row['severity'] = severity
        if severity == 'critical' or severity == 'warning' and level == 'ok':
            level = severity
    if not complete or any(r['value'] is None or r['severity'] == 'unknown'
                           for r in fans + [r for r in temps if r['name'] in required]):
        if level == 'ok':
            level = 'unknown'
    return level


def write(name, value, mode=0o600):
    path = ROOT / name
    temporary = path.with_suffix('.tmp')
    temporary.write_text(value, encoding='ascii')
    temporary.chmod(mode)
    temporary.replace(path)


def state():
    try:
        return json.loads((ROOT / 'state.json').read_text(encoding='ascii'))
    except (OSError, ValueError):
        return {'mode': 'unknown', 'speed': None, 'result': 'unknown', 'at': None}


def set_state(mode, speed, result):
    value = {'mode': mode, 'speed': speed, 'result': result, 'at': time.time()}
    write('state.json', json.dumps(value))
    LOG.info('mode=%s speed=%s result=%s', mode, speed, result)
    return value


def auto(reason):
    try:
        ipmi('raw', '0x30', '0x30', '0x01', '0x01')
    except (OSError, subprocess.SubprocessError):
        return set_state('unknown', None, 'auto_failed')
    return set_state('auto', None, reason)


@contextmanager
def locked():
    import fcntl

    with (ROOT / 'control.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def policy():
    data = json.loads(CONFIG.read_text(encoding='utf-8'))
    names = data['required_temperatures']
    minimum_cpu = data.get('min_coretemp_sensors', 0)
    if (type(data['min_speed']) is not int or data['min_speed'] not in SPEEDS
            or type(minimum_cpu) is not int or not 0 <= minimum_cpu <= 64
            or not 0 < data['warning_c'] < data['critical_c'] <= 85
            or not isinstance(names, list) or not names
            or not all(isinstance(name, str) and name.strip() for name in names)
            or not isinstance(data['asset_id'], str) or not data['asset_id'].strip()):
        raise ValueError('Invalid fan policy')
    return data


def refresh(protect=True):
    settings = policy()
    timestamp = time.time()
    try:
        rows = parse_sensors(ipmi('sensor', 'list'))
    except (ValueError, OSError, subprocess.SubprocessError):
        rows = []
        LOG.warning('IPMI sensor collection failed')
    rows.extend(cpu_temperatures(len(rows) + 1))
    level = health(rows, settings)
    if protect and (state()['mode'] == 'unknown' or state()['mode'] == 'manual' and level != 'ok'):
        auto('guard_auto')
    snapshot = {
        'at': timestamp, 'asset_id': settings['asset_id'], 'hostname': socket.gethostname(),
        'model': 'Dell PowerEdge R710', 'health': level, 'sensors': rows,
        'policy': {k: settings[k] for k in ('min_speed', 'warning_c', 'critical_c')},
    }
    if protect:
        write('guard.json', json.dumps({'at': timestamp, 'health': level}))
    wire = base64.b64encode(zlib.compress(json.dumps(snapshot, separators=(',', ':')).encode())).decode()
    header = hashlib.sha256(wire.encode()).hexdigest()
    chunks = [wire[i:i + 180] for i in range(0, len(wire), 180)]
    write('snmp.txt', header + '\n' + '\n'.join(chunks) + '\n', 0o644)


def command(request):
    settings = policy()
    action = request.get('action')
    if request.get('asset_id') != settings['asset_id']:
        return {'result': 'asset_mismatch'}
    allowed = {'action', 'asset_id', 'speed'} if action == 'manual' else {'action', 'asset_id'}
    if set(request) != allowed or action not in {'status', 'manual', 'auto', 'emergency'}:
        return {'result': 'invalid_request'}
    if action == 'status':
        try:
            ipmi('mc', 'info')
            connection = 'online'
        except (OSError, subprocess.SubprocessError):
            connection = 'offline'
        return {**state(), 'connection': connection}
    if action in {'auto', 'emergency'}:
        return auto('emergency_auto' if action == 'emergency' else 'auto_applied')
    speed = request['speed']
    if type(speed) is not int or speed not in SPEEDS or speed < settings['min_speed']:
        return {**state(), 'result': 'speed_blocked'}
    try:
        sample = json.loads((ROOT / 'guard.json').read_text(encoding='ascii'))
        safe = 0 <= time.time() - sample['at'] <= MAX_AGE and sample['health'] == 'ok'
    except (OSError, ValueError, KeyError):
        safe = False
    if not safe:
        return {**auto('guard_auto'), 'result': 'unsafe' if state()['mode'] == 'auto' else 'auto_failed'}
    # Persist uncertainty before touching the BMC so the guard recovers interrupted writes.
    set_state('unknown', None, 'manual_pending')
    try:
        ipmi('raw', '0x30', '0x30', '0x01', '0x00')
        ipmi('raw', '0x30', '0x30', '0x02', '0xff', f'0x{speed:02x}')
    except (OSError, subprocess.SubprocessError):
        return auto('manual_failed_auto')
    return set_state('manual', speed, 'manual_applied')


def notify(message):
    address = os.environ.get('NOTIFY_SOCKET')
    if address:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
            channel.connect('\0' + address[1:] if address.startswith('@') else address)
            channel.sendall(message.encode())


def main():
    logging.basicConfig(level=logging.INFO)
    product = Path('/sys/class/dmi/id/product_name').read_text().strip()
    if product != 'PowerEdge R710':
        raise SystemExit('Fan control requires a physical Dell PowerEdge R710')
    if sys.argv[1:] in (['guard'], ['monitor']):
        protect = sys.argv[1] == 'guard'
        if protect:
            with locked():
                (ROOT / 'guard.json').unlink(missing_ok=True)
                auto('startup_auto')
        notify('READY=1')
        while True:
            with locked():
                refresh(protect=protect)
            notify('WATCHDOG=1')
            time.sleep(PERIOD)
    elif sys.argv[1:] == ['auto']:
        with locked():
            (ROOT / 'guard.json').unlink(missing_ok=True)
            (ROOT / 'snmp.txt').unlink(missing_ok=True)
            if auto('service_stop_auto')['mode'] != 'auto':
                raise SystemExit(1)
    elif sys.argv[1:] == ['control']:
        from logging.handlers import SysLogHandler

        if Path('/dev/log').exists():
            syslog = SysLogHandler(address='/dev/log')
            syslog.ident = 'theaz-fan: '
            LOG.addHandler(syslog)
        raw = sys.stdin.buffer.readline(1025)
        if len(raw) > 1024:
            raise SystemExit(2)
        request = json.loads(raw)
        if not isinstance(request, dict):
            raise SystemExit(2)
        with locked():
            print(json.dumps(command(request)), flush=True)
    else:
        raise SystemExit(2)


if __name__ == '__main__':
    main()
