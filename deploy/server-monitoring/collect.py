#!/usr/bin/python3
"""Read-only R710 telemetry exported by Net-SNMP; no fan commands."""
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
import zlib

OUT = Path('/run/theaz-server/snapshot')
NUMBER = re.compile(r'^[0-9]+$')


def read(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return ''


def number(value):
    return int(value) if NUMBER.fullmatch(value) else None


def command(*args, timeout=5):
    try:
        return subprocess.run(args, timeout=timeout, capture_output=True, text=True,
                              errors='replace', env={**os.environ, 'LC_ALL': 'C'}).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ''


def cpu_and_memory():
    cpu = list(map(int, read('/proc/stat').splitlines()[0].split()[1:9]))
    memory = {line.split(':', 1)[0]: int(line.split()[1])*1024 for line in read('/proc/meminfo').splitlines()}
    return {'cpu_total': sum(cpu), 'cpu_idle': cpu[3] + cpu[4], 'load': os.getloadavg(),
            'ram_total': memory['MemTotal'], 'ram_used': memory['MemTotal']-memory['MemAvailable'],
            'swap_total': memory['SwapTotal'], 'swap_used': memory['SwapTotal']-memory['SwapFree'],
            'uptime': float(read('/proc/uptime').split()[0]),
            'proxmox_service': command('/usr/bin/systemctl', 'is-active', 'pveproxy').strip() or None}


def ipmi_discrete(kind):
    result = []
    lock = Path('/run/theaz-fan/control.lock')
    try:
        stream = lock.open('a')
    except OSError:
        stream = None
    if stream is not None:
        try:
            deadline = time.monotonic() + 3
            while True:
                try:
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        return result
                    time.sleep(0.05)
            output = command('/usr/bin/ipmitool', '-I', 'open', 'sdr', 'type', kind)
        finally:
            stream.close()
    else:
        output = command('/usr/bin/ipmitool', '-I', 'open', 'sdr', 'type', kind)
    for line in output.splitlines():
        parts = [field.strip() for field in line.split('|')]
        if len(parts) == 5:
            name, sensor, status, entity, detail = parts
            result.append(dict(name=name, sensor=sensor, status=status, entity=entity, detail=detail))
    return result


def hardware():
    controllers = Path('/sys/devices/system/edac/mc')
    counts = {}
    for key in ('ce_count', 'ue_count'):
        values = [number(read(f)) for f in controllers.glob('mc[0-9]*/' + key)]
        counts[key] = sum(values) if values and all(v is not None for v in values) else None
    return {'power': ipmi_discrete('Power Supply'), 'intrusion': ipmi_discrete('Physical Security'),
            'ecc_corrected': counts['ce_count'], 'ecc_uncorrected': counts['ue_count']}


def storage():
    stats = {line.split()[2]: line.split()[3:] for line in read('/proc/diskstats').splitlines() if len(line.split()) >= 14}
    disks = []
    for device in sorted(Path('/sys/block').iterdir()):
        if not re.fullmatch(r'(?:sd[a-z]+|hd[a-z]+|vd[a-z]+|nvme\d+n\d+)', device.name):
            continue
        if len(disks) >= 12:
            break
        name = device.name
        try:
            smart = json.loads(command('/usr/sbin/smartctl', '-j', '-H', '-A', '/dev/' + name, timeout=3))
        except ValueError:
            smart = {}
        sectors = number(read(device / 'size'))
        values = stats.get(name, [])
        disks.append(dict(name=name, model=read(device / 'device/model') or smart.get('model_name'),
                          capacity=sectors*512 if sectors is not None else None,
                          temperature=smart.get('temperature', {}).get('current'),
                          smart=smart.get('smart_status', {}).get('passed'),
                          read_bytes=int(values[2])*512 if values else None,
                          write_bytes=int(values[6])*512 if values else None,
                          activity_ms=int(values[9]) if values else None))
    pools = []
    for line in command('/usr/sbin/zpool', 'list', '-H', '-p', '-o', 'name,health,size,alloc').splitlines():
        fields = line.split()
        if len(fields) == 4:
            pools.append(dict(name=fields[0], status=fields[1], total=number(fields[2]), used=number(fields[3])))
    raids = [{'name': path.parent.parent.name, 'status': read(path) or None,
              'degraded': number(read(path.parent / 'degraded'))}
             for path in Path('/sys/block').glob('md*/md/array_state')]
    return {'disks': disks, 'pools': pools, 'raid': raids}


def network():
    interfaces = []
    for path in sorted(Path('/sys/class/net').iterdir())[:48]:
        counters = {key: number(read(path / 'statistics' / key)) for key in
                    ('rx_bytes', 'tx_bytes', 'rx_errors', 'tx_errors', 'rx_dropped', 'tx_dropped')}
        interfaces.append(dict(name=path.name, status=read(path / 'operstate'),
                               speed_mbps=number(read(path / 'speed')), **counters))
    bonds = []
    for path in sorted(Path('/proc/net/bonding').glob('*'))[:8]:
        bond = {'name': path.name, 'slaves': []}
        slave = None
        for line in read(path).splitlines():
            key, separator, value = line.partition(':')
            if not separator:
                continue
            value = value.strip()
            if key == 'Slave Interface':
                slave = {'name': value}
                bond['slaves'].append(slave)
            elif key in ('MII Status', 'Speed', 'Aggregator ID', 'Link Failure Count'):
                (slave if slave is not None else bond)[key] = value
            elif key in ('Bonding Mode', 'LACP rate', 'Number of ports', 'Partner Mac Address'):
                bond[key] = value
        bonds.append(bond)
    return {'interfaces': interfaces, 'bonds': bonds}


def main():
    sample = {'at': time.time(), 'hostname': os.uname().nodename,
              'system': cpu_and_memory(), 'network': network(),
              'storage': storage(), 'hardware': hardware()}
    encoded = base64.b64encode(zlib.compress(json.dumps(sample, separators=(',', ':')).encode())).decode()
    checksum = hashlib.sha256(encoded.encode()).hexdigest()
    temporary = OUT.with_suffix('.tmp')
    temporary.write_text(checksum+'\n'+'\n'.join(encoded[i:i+180] for i in range(0, len(encoded), 180))+'\n', encoding='ascii')
    temporary.chmod(0o644)
    temporary.replace(OUT)


if __name__ == '__main__':
    main()
