"""Collect server telemetry and feed the existing durable alert pipeline."""
import asyncio
import base64
from contextlib import closing
import hashlib
import json
import os
import sqlite3
import time
import zlib

from app.dashboard.fan_control import telemetry as fan_snapshot

TARGET = 'server_r710'
NAME = 'Dell PowerEdge R710'


async def linux_snapshot(host):
    from pysnmp.hlapi.v3arch.asyncio import (
        ContextData, ObjectIdentity, ObjectType, SnmpEngine, UdpTransportTarget,
        UsmUserData, usmAesCfb128Protocol, usmHMACSHAAuthProtocol, walk_cmd,
    )
    token = b'theaz-server'
    oid = '1.3.6.1.4.1.8072.1.3.2.4.1.2.' + '.'.join(map(str, (len(token), *token)))
    engine = SnmpEngine()
    try:
        auth = UsmUserData(os.environ['FAN_SNMP_USER'], authKey=os.environ['FAN_SNMP_AUTH'],
                          privKey=os.environ['FAN_SNMP_PRIV'], authProtocol=usmHMACSHAAuthProtocol,
                          privProtocol=usmAesCfb128Protocol)
        target = await UdpTransportTarget.create((host, int(os.getenv('FAN_SNMP_PORT', '161'))),
                                                 timeout=1.5, retries=0)
        lines = []
        async for error, status, _, rows in walk_cmd(engine, auth, target, ContextData(),
                ObjectType(ObjectIdentity(oid)), lookupMib=False, lexicographicMode=False, maxRows=64, maxCalls=65):
            if error or status:
                return {}
            for name, value in rows:
                if name.prettyPrint() != f'{oid}.{len(lines)+1}':
                    return {}
                lines.append(value.asOctets().decode('ascii'))
        raw = ''.join(lines[1:]).encode()
        if not lines or hashlib.sha256(raw).hexdigest() != lines[0]:
            return {}
        inflater = zlib.decompressobj()
        content = inflater.decompress(base64.b64decode(raw, validate=True), 250000)
        if not inflater.eof or inflater.unused_data:
            return {}
        value = json.loads(content)
        return value if 0 <= time.time()-value['at'] <= 100 else {}
    finally:
        engine.close_dispatcher()


def ratio(used, total):
    return round(100*used/total, 1) if isinstance(used, (float, int)) and total and 0 <= used <= total else None


def difference(value, previous, key):
    a, b = value.get(key), previous.get(key)
    return a-b if isinstance(a, (int, float)) and isinstance(b, (int, float)) and a >= b else None


def rates(now, previous):
    system = now.get('system', {})
    old = previous.get('system', {})
    elapsed = now.get('at', 0)-previous.get('at', 0)
    same_boot = 0 < elapsed <= 180 and system.get('uptime', 0) >= old.get('uptime', 0)
    total = difference(system, old, 'cpu_total') if same_boot else None
    idle = difference(system, old, 'cpu_idle') if same_boot else None
    system['cpu'] = ratio(total-idle, total) if total and idle is not None else None
    system['memory'] = ratio(system.get('ram_used'), system.get('ram_total'))
    system['swap'] = ratio(system.get('swap_used'), system.get('swap_total'))
    for section, key, divisor in (('network', 'interfaces', 8), ('storage', 'disks', 1)):
        prior = {r['name']: r for r in previous.get(section, {}).get(key, [])}
        for row in now.get(section, {}).get(key, []):
            old_row = prior.get(row['name'], {})
            for counter in (('rx_bytes','tx_bytes','rx_errors','tx_errors','rx_dropped','tx_dropped')
                            if section == 'network' else ('read_bytes','write_bytes','activity_ms')):
                change = difference(row, old_row, counter) if same_boot else None
                row[counter+'_rate'] = round(change*divisor/elapsed, 2) if change is not None else None
    return now


def conditions(data):
    hardware, system = data.get('hardware', {}), data.get('system', {})
    sensor_state = data.get('fan', {}).get('health')
    items = {
        'sensor_warning': (sensor_state == 'warning' if sensor_state in {'warning','critical','ok'} else None, 'Warning', 'Suhu atau sensor IPMI'),
        'sensor_critical': (sensor_state == 'critical' if sensor_state in {'warning','critical','ok'} else None, 'Critical', 'Suhu atau sensor IPMI kritis'),
        'ecc': (hardware.get('ecc_uncorrected') > 0 if hardware.get('ecc_uncorrected') is not None else None, 'Critical', 'ECC tidak terkoreksi'),
        'ecc_corrected': (hardware.get('ecc_corrected') > 0 if hardware.get('ecc_corrected') is not None else None, 'Warning', 'ECC terkoreksi'),
        'proxmox': (system['proxmox_service'] != 'active' if system.get('proxmox_service') else None, 'Critical', 'Layanan pveproxy'),
    }
    for key, label in (('cpu','CPU'),('memory','RAM'),('swap','Swap')):
        metric = system.get(key)
        items[key+'_warning'] = (85 <= metric < 95 if metric is not None else None,
                                 'Warning', label+' 85–95%')
        items[key+'_critical'] = (metric >= 95 if metric is not None else None,
                                  'Critical', label+' ≥ 95%')
    for row in hardware.get('power', []):
        detail = row['detail'].casefold()
        if row['status'] not in ('ok', 'ns'):
            bad = True
        elif not detail:
            bad = None
        elif 'redundancy' in row['name'].casefold():
            bad = 'fully redundant' not in detail
        else:
            bad = 'presence detected' not in detail
        items['power_'+row['sensor']] = (bad, 'Critical', row['name']+' '+row['entity'])
    for row in hardware.get('intrusion', []):
        detail = row['detail'].casefold()
        if detail or row['status'] == 'ok':
            items['intrusion_'+row['sensor']] = (bool(detail and 'deassert' not in detail), 'Critical', 'Chassis intrusion')
    for disk in data.get('storage', {}).get('disks', []):
        items['smart_'+disk['name']] = (not disk['smart'] if disk['smart'] is not None else None, 'Critical', 'SMART '+disk['name'])
        temperature = disk.get('temperature')
        items['disk_temp_warning_'+disk['name']] = (55 <= temperature < 65 if temperature is not None else None,
                                                     'Warning', 'Temperatur disk '+disk['name']+' 55–65 °C')
        items['disk_temp_critical_'+disk['name']] = (temperature >= 65 if temperature is not None else None,
                                                      'Critical', 'Temperatur disk '+disk['name']+' ≥ 65 °C')
    for pool in data.get('storage', {}).get('pools', []):
        items['pool_'+pool['name']] = (pool['status'] != 'ONLINE','Critical','ZFS '+pool['name'])
        percent = ratio(pool['used'], pool['total'])
        items['storage_warning_'+pool['name']] = (85 <= percent < 95 if percent is not None else None,
                                                   'Warning','Kapasitas ZFS '+pool['name']+' 85–95%')
        items['storage_critical_'+pool['name']] = (percent >= 95 if percent is not None else None,
                                                   'Critical','Kapasitas ZFS '+pool['name']+' ≥ 95%')
    for array in data.get('storage', {}).get('raid', []):
        items['raid_'+array['name']] = (array['degraded'] > 0 if array['degraded'] is not None else None,
                                         'Critical', 'RAID '+array['name'])
    for bond in data.get('network', {}).get('bonds', []):
        for slave in bond['slaves']:
            state = slave.get('MII Status')
            items['bond_'+bond['name']+'_'+slave['name']] = (state != 'up' if state else None,
                                                           'Warning', 'Link bond '+slave['name'])
    for interface in data.get('network', {}).get('interfaces', []):
        if interface['name'] == 'lo':
            continue
        errors = [interface.get(key) for key in ('rx_errors_rate','tx_errors_rate')]
        drops = [interface.get(key) for key in ('rx_dropped_rate','tx_dropped_rate')]
        for suffix, values in (('error', errors), ('drop', drops)):
            items[suffix+'_'+interface['name']] = (any(value > 0 for value in values) if all(value is not None for value in values) else None,
                                                  'Warning', f'Paket {suffix} pada {interface["name"]}')
    return items


def condition_evidence(key, data, rank, label):
    """Attach the real reading that caused a server alert when it is available."""
    name = key.removeprefix(TARGET + ':')
    result = {'status': rank, 'metric': label, 'device': NAME}
    system = data.get('system', {})
    hardware = data.get('hardware', {})
    storage = data.get('storage', {})
    network = data.get('network', {})

    for metric in ('cpu', 'memory', 'swap'):
        if name in {metric + '_warning', metric + '_critical'}:
            value = system.get(metric)
            if value is not None:
                result.update(value=round(value, 1), threshold=85 if name.endswith('_warning') else 95, unit='%')
            break
    if name in {'ecc', 'ecc_corrected'}:
        value = hardware.get('ecc_uncorrected' if name == 'ecc' else 'ecc_corrected')
        if value is not None:
            result.update(value=value, unit='error')
    if name == 'proxmox':
        result.update(value=system.get('proxmox_service'), unit='')
    if name in {'sensor_warning', 'sensor_critical'}:
        wanted = 'warning' if name.endswith('warning') else 'critical'
        readings = [f"{row.get('name')}: {row.get('value')} °C" for row in data.get('fan', {}).get('sensors', [])
                    if row.get('kind') == 'temperature' and row.get('severity') == wanted and row.get('value') is not None]
        if readings:
            result['reading'] = '; '.join(readings[:8])
            result['unit'] = '°C'
    if name.startswith('disk_temp_warning_') or name.startswith('disk_temp_critical_'):
        rows = storage.get('disks', [])
        disk = next((row for row in rows if name.endswith('_' + row.get('name', ''))), None)
        if disk and disk.get('temperature') is not None:
            result.update(value=disk['temperature'], threshold=55 if name.startswith('disk_temp_warning_') else 65, unit='°C')
    if name.startswith('smart_'):
        disk = next((row for row in storage.get('disks', []) if name.endswith('_' + row.get('name', ''))), None)
        if disk and disk.get('smart') is not None:
            result.update(value='Sehat' if disk['smart'] else 'Perlu diperiksa', unit='')
    if name.startswith(('storage_warning_', 'storage_critical_')):
        pool = next((row for row in storage.get('pools', []) if name.endswith('_' + row.get('name', ''))), None)
        used = ratio(pool.get('used'), pool.get('total')) if pool else None
        if used is not None:
            result.update(value=used, threshold=85 if name.startswith('storage_warning_') else 95, unit='%')
    if name.startswith('raid_'):
        array = next((row for row in storage.get('raid', []) if name.endswith('_' + row.get('name', ''))), None)
        if array and array.get('degraded') is not None:
            result.update(value=array['degraded'], unit='disk bermasalah')
    if name.startswith('bond_'):
        slave_name = name.rsplit('_', 1)[-1]
        slave = next((slave for bond in network.get('bonds', []) for slave in bond.get('slaves', [])
                      if slave.get('name') == slave_name), None)
        if slave:
            result.update(value=slave.get('MII Status'), unit='')
    if name.startswith(('error_', 'drop_')):
        interface_name = name.split('_', 1)[1]
        interface = next((row for row in network.get('interfaces', []) if row.get('name') == interface_name), None)
        counter = ('rx_errors_rate', 'tx_errors_rate') if name.startswith('error_') else ('rx_dropped_rate', 'tx_dropped_rate')
        values = [interface.get(field) for field in counter] if interface else []
        available = [value for value in values if value is not None]
        if available:
            result.update(value=max(available), unit='paket/detik')
    return result


async def run(database, alerts):
    host = os.getenv('FAN_PROXMOX_HOST')
    asset = os.getenv('FAN_ASSET_ID')
    if not host or not asset or os.getenv('NMS_SERVER_MONITORING') != 'true':
        return
    while True:
        async def bounded(coro):
            try:
                return await asyncio.wait_for(coro, 8)
            except Exception:
                return {}
        raw, fan = await asyncio.gather(bounded(linux_snapshot(host)), bounded(fan_snapshot(host, asset)))
        before = database.history(TARGET, 1)
        data = rates(raw, before[0]['sample'] if before else {})
        data['fan'] = fan.get('sample', {})
        data['connections'] = {
            'snmp': 'online' if raw.get('at') else 'offline',
            'sensor_telemetry': fan.get('connection', 'unknown'),
        }
        evaluated = conditions(data)
        evaluated['sensor_telemetry'] = (
            not bool(data['fan']) if raw.get('at') else None,
            'Warning', 'Telemetry sensor IPMI melalui SNMP tidak tersedia')
        pve = database.history('proxmox_resources', 1)
        if pve and os.getenv('PROXMOX_TOKEN_ID'):
            status = pve[0].get('status')
            evaluated['api'] = (status != 'UP', 'Warning', 'API Proxmox')
            for disk in pve[0].get('storage', []):
                percent = ratio(disk.get('disk'), disk.get('maxdisk'))
                evaluated['storage_warning_'+disk['id']] = (85 <= percent < 95 if percent is not None else None,
                                                            'Warning', 'Kapasitas storage '+disk['storage']+' 85–95%')
                evaluated['storage_critical_'+disk['id']] = (percent >= 95 if percent is not None else None,
                                                             'Critical', 'Kapasitas storage '+disk['storage']+' ≥ 95%')
        evaluated['collector'] = (not bool(raw.get('at')), 'Warning', 'Snapshot server tidak tersedia')
        severity = next((level for level in ('Critical','Warning')
                         if any(bad and rank == level for bad, rank, _ in evaluated.values())),
                        'Normal' if raw.get('at') and data['fan'].get('health') == 'ok' else 'N/A')
        data['health'] = severity
        data['issues'] = [{'label': label, 'severity': rank} for bad, rank, label in evaluated.values() if bad]
        database.save({'target': TARGET, 'method': 'SNMPv3', 'status': 'UP' if raw.get('at') else 'UNKNOWN', 'sample': data})
        for key, (bad, rank, label) in evaluated.items():
            if bad is not None or TARGET+':'+key in database.states():
                evidence = condition_evidence(TARGET+':'+key, data, rank if bad else 'Normal', label)
                alerts.observe(TARGET+':'+key, bad, evidence,
                               required=1 if rank == 'Critical' else 2)
        await asyncio.sleep(40)


def dashboard(directory):
    from pathlib import Path
    path = Path(directory) / 'nms.sqlite3'
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro', uri=True, timeout=3)) as db:
        checks = db.execute('SELECT ts,payload FROM checks WHERE target=? ORDER BY id DESC LIMIT 180', (TARGET,)).fetchall()
        rows = db.execute("SELECT ts,kind,payload FROM events WHERE key GLOB 'server_r710:*' ORDER BY id DESC LIMIT 30").fetchall()
    history = []
    for saved, row in reversed(checks):
        sample = json.loads(row)['sample']
        system = sample.get('system', {})
        temps = [x['value'] for x in sample.get('fan', {}).get('sensors', [])
                 if x.get('source') == 'coretemp' and x.get('value') is not None]
        network = sample.get('network', {})
        bonds = {bond['name'] for bond in network.get('bonds', [])}
        bond = next((row for row in network.get('interfaces', []) if row['name'] in bonds), {})
        history.append({'time': saved, **{key: system.get(key) for key in ('cpu','memory','swap')},
                        'temperature': max(temps, default=None),
                        'rx': bond.get('rx_bytes_rate'), 'tx': bond.get('tx_bytes_rate')})
    current = json.loads(checks[0][1])['sample'] if checks and time.time()-checks[0][0] <= 120 else None
    return {'sample': current, 'history': history,
            'events': [{'time': timestamp, 'kind': kind, **{k: json.loads(payload).get('value', {}).get(k)
                       for k in ('status','metric')}} for timestamp, kind, payload in rows]}
