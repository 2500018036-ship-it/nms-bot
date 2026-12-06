"""Bounded SNMP discovery and explicit enrollment of observed hosts."""
import asyncio
import ipaddress
import json
import logging
import os
import re
import secrets
import subprocess
import threading
import time
from pathlib import Path

from app.dashboard.credentials import CredentialVault, CredentialVaultUnavailable
from app.dashboard.permissions import permissions, require
from app.dashboard.platform import Conflict, Missing
from app.monitoring.inventory import scheduled
from app.monitoring.snmp import probe

LOG = logging.getLogger(__name__)
PRIVATE = tuple(ipaddress.ip_network(x) for x in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
INTERVAL = 900
CATEGORIES = ['network_status', 'latency', 'system_information', 'interfaces', 'traffic',
              'bandwidth', 'cpu', 'memory', 'storage', 'temperature', 'sensors']
KNOWN_MACS = {'20:E1:5D:91:53:DC': ('TP-Link', 'TL-WR820N', 'router')}


def router_networks():
    if not os.getenv('NMS_DISCOVERY_ROUTER'):
        return []
    networks = [ipaddress.IPv4Network(value) for value in
                os.getenv('NMS_DISCOVERY_ROUTER_SUBNETS', '').split(',') if value]
    if len(networks) > 8 or any(n.prefixlen < 24 or not any(n.subnet_of(block) for block in PRIVATE) for n in networks):
        raise ValueError('invalid_discovery_config')
    return networks


def configuration():
    path = os.getenv('NMS_DISCOVERY_CONFIG')
    if not path:
        return []
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(data, list) or not 1 <= len(data) <= 4:
        raise ValueError('invalid_discovery_config')
    targets = []
    for entry in data:
        network = ipaddress.IPv4Network(entry['subnet'])
        if network.prefixlen < 24 or not any(network.subnet_of(block) for block in PRIVATE):
            raise ValueError('invalid_discovery_config')
        if any(network.overlaps(previous) for previous, _ in targets):
            raise ValueError('invalid_discovery_config')
        profiles = entry['profiles']
        if not isinstance(profiles, list) or not 1 <= len(profiles) <= 3:
            raise ValueError('invalid_discovery_config')
        checked = [CredentialVault.validate({**CredentialVault.EMPTY,
                   'snmp': {**CredentialVault.EMPTY['snmp'], **profile}})[0]['snmp'] for profile in profiles]
        for profile in checked:
            if profile['version'] == 'v2c' and profile['community']:
                continue
            if profile['version'] == 'v3' and all(profile[k] for k in ('username', 'auth_secret', 'privacy_secret')):
                continue
            raise ValueError('invalid_discovery_config')
        targets.append((network, checked))
    return targets


def neighbors():
    try:
        if os.name == 'nt':
            raw = subprocess.run([str(Path(os.environ['SystemRoot']) / 'System32/arp.exe'), '-a'],
                                 capture_output=True, text=True, errors='replace', timeout=3, check=True).stdout
        else:
            raw = Path('/proc/net/arp').read_text()
    except (OSError, subprocess.SubprocessError):
        return {}
    found = {}
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) < 3 or not re.fullmatch(r'\d+\.\d+\.\d+\.\d+', fields[0]):
            continue
        mac = (fields[1] if os.name == 'nt' else fields[3] if len(fields) > 3 and fields[2] == '0x2' else '').replace('-', ':').upper()
        if re.fullmatch(r'(?:[0-9A-F]{2}:){5}[0-9A-F]{2}', mac) and mac not in {'00:00:00:00:00:00', 'FF:FF:FF:FF:FF:FF'}:
            found[fields[0]] = mac
    return found


def classify(oid, description):
    oid = oid.strip('.')
    text = description.casefold()
    for prefix, word, vendor, kind in (
        ('14988', 'mikrotik', 'MikroTik', 'router'),
        ('9', 'cisco', 'Cisco', 'switch' if any(x in text for x in ('switch', 'catalyst', 'sf200', 'sg200')) else 'generic'),
        ('674', 'dell', 'Dell', 'server' if any(x in text for x in ('poweredge', 'idrac', 'server')) else 'generic'),
    ):
        if oid.startswith(f'1.3.6.1.4.1.{prefix}.') or oid == f'1.3.6.1.4.1.{prefix}' or word in text:
            return vendor, kind
    return '', 'generic'


class NetworkDiscovery:
    def __init__(self, store, vault):
        self.store, self.vault = store, vault
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.last_started = 0
        self.thread = None
        with store.db() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS network_candidates (
                id TEXT PRIMARY KEY, host TEXT NOT NULL UNIQUE, mac TEXT, identity TEXT,
                data TEXT NOT NULL, profile INTEGER, seen REAL NOT NULL, approved TEXT)''')

    def config(self):
        try:
            router_networks()
            return configuration(), None
        except (OSError, ValueError, TypeError, KeyError):
            return [], 'invalid_discovery_config'

    def public(self, session):
        require(session, 'monitor.read')
        targets, error = self.config()
        networks = list(dict.fromkeys([network for network, _ in targets] + router_networks())) if not error else []
        now = time.time()
        with self.store.db() as db:
            rows = db.execute('SELECT id,host,mac,data,profile,seen,approved FROM network_candidates ORDER BY seen DESC').fetchall()
        return {'subnets': [str(n) for n in networks], 'error': error, 'running': self.lock.locked(),
                'source': 'mikrotik' if os.getenv('NMS_DISCOVERY_ROUTER') else 'subnet',
                'last_scan': self.last_started or None, 'can_manage': 'inventory.manage' in permissions(session),
                'devices': [dict(json.loads(data), id=key, host=host, mac=mac, last_seen=seen, approved=approved,
                                 can_approve=(profile is not None or json.loads(data).get('method') == 'icmp') and now-seen <= 2*INTERVAL)
                            for key, host, mac, data, profile, seen, approved in rows
                            if any(ipaddress.IPv4Address(host) in n for n in networks)]}

    async def collect(self, targets):
        from app.monitoring import icmp, snmp_neighbors
        semaphore = asyncio.Semaphore(16)
        router = os.getenv('NMS_DISCOVERY_ROUTER')
        neighbor_map = {}
        if router:
            router_profiles = next((profiles for net, profiles in targets if ipaddress.IPv4Address(router) in net), [])
            for profile in router_profiles:
                neighbor_map = await snmp_neighbors.read(router, profile, router_networks())
                if neighbor_map:
                    break
        addresses = ({str(net.network_address) for net, _ in targets if net.prefixlen == 32} | neighbor_map.keys()
                     if router else {str(address) for net, _ in targets for address in net.hosts()})

        def profiles_for(address):
            return next((profiles for net, profiles in targets if ipaddress.IPv4Address(address) in net), [])

        async def identify(address, profiles):
            async with semaphore:
                for index, profile in enumerate(profiles):
                    sample = await probe('discovery', address, 161, profile, ['system_information', 'discovery_identity'])
                    if sample.get('status') == 'UP':
                        info = sample['system_info']
                        vendor, kind = classify(info['object_id'], info['description'])
                        name = info['name']
                        model = ''
                        if address == os.getenv('FAN_PROXMOX_HOST') and os.getenv('FAN_ASSET_ID'):
                            from app.dashboard.fan_control import telemetry
                            try:
                                hardware = await asyncio.wait_for(telemetry(address, os.environ['FAN_ASSET_ID']), 5)
                                model = hardware.get('sample', {}).get('model', '')
                                if model:
                                    vendor, kind = classify('', model)
                            except Exception:
                                LOG.debug('discovery_fan_identity_unavailable')
                        return address, index, {'hostname': name, 'sys_name': name,
                                                'sys_descr': info['description'], 'sys_object_id': info['object_id'],
                                                'vendor': vendor, 'type': kind, 'model': model,
                                                'method': 'snmp', 'snmp_mac': sample.get('mac_address', '') or neighbor_map.get(address, '')}
                mac = neighbor_map.get(address)
                if mac and (await icmp.probe('discovery', address))['status'] == 'UP':
                    vendor, model, kind = KNOWN_MACS.get(mac, ('', '', 'generic'))
                    return address, None, {'hostname': '', 'vendor': vendor, 'type': kind, 'model': model,
                                           'method': 'icmp', 'snmp_mac': mac}
            return address, None, {}

        results = await asyncio.gather(*(identify(address, profiles_for(address)) for address in sorted(addresses)))
        return [row for row in results if row[2]] if router else results

    def persist(self, observations):
        cache = neighbors()
        now = time.time()
        with self.store.db() as db:
            db.execute('BEGIN IMMEDIATE')
            inventory = self.store.list('inventory')
            for host, profile, data in observations:
                mac = data.pop('snmp_mac', '') or cache.get(host, '')
                if profile is None and not mac:
                    continue
                name = data.get('sys_name', '').casefold()
                oid = data.get('sys_object_id', '')
                identity = f'{oid}|{name}' if oid and name else ''
                current = db.execute('SELECT id,host,approved FROM network_candidates WHERE host=?', (host,)).fetchone()
                matched = db.execute('''SELECT id,host,approved FROM network_candidates
                    WHERE (mac=? AND mac!='') OR (identity=? AND identity!='' AND (mac='' OR ?=''))
                    ORDER BY approved IS NULL,seen DESC LIMIT 1''', (mac, identity, mac)).fetchone()
                existing = next((r['id'] for r in inventory if r['host'] == host or mac and r.get('mac_address') == mac), None)
                if current and matched and current[0] != matched[0]:
                    continue
                previous = current or matched
                key, _, approved = previous or (secrets.token_hex(12), host, None)
                # Keep the enrolled address stable if an identical device appears on a new IP.
                if approved and previous[1] != host:
                    continue
                db.execute('''INSERT INTO network_candidates VALUES(?,?,?,?,?,?,?,?)
                    ON CONFLICT(id) DO UPDATE SET host=excluded.host,mac=excluded.mac,
                    identity=excluded.identity,data=excluded.data,profile=excluded.profile,seen=excluded.seen,approved=excluded.approved''',
                    (key, host, mac, identity, json.dumps(data), profile, now, existing))

    def launch(self):
        targets, _ = self.config()
        if not targets or not self.lock.acquire(blocking=False):
            return False
        if time.time()-self.last_started < 45:
            self.lock.release()
            return False
        self.last_started = time.time()

        def scan():
            try:
                self.persist(asyncio.run(self.collect(targets)))
            except Exception:
                LOG.exception('network_discovery_failed')
            finally:
                self.lock.release()
        threading.Thread(target=scan, daemon=True).start()
        return True

    def start(self):
        if self.thread is not None:
            return

        def schedule():
            while not self.stop.is_set():
                self.launch()
                if self.stop.wait(INTERVAL):
                    break
        self.thread = threading.Thread(target=schedule, daemon=True)
        self.thread.start()

    def approve(self, key, session):
        actor = require(session, 'inventory.manage')
        targets, _ = self.config()
        with self.store.db() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT host,mac,data,profile,seen,approved FROM network_candidates WHERE id=?', (key,)).fetchone()
            if not row:
                raise Missing()
            host, mac, payload, profile, seen, approved = row
            if approved and db.execute('SELECT 1 FROM objects WHERE id=?', (approved,)).fetchone():
                return {'ok': True, 'id': approved}
            profiles = next((items for net, items in targets if ipaddress.IPv4Address(host) in net), [])
            data = json.loads(payload)
            icmp = data.get('method') == 'icmp' and any(ipaddress.IPv4Address(host) in n for n in router_networks())
            if (not icmp and (profile is None or not 0 <= profile < len(profiles))) or time.time()-seen > 2*INTERVAL:
                raise ValueError('discovery_snmp_required')
            items = self.store.list('inventory')
            if any(r['host'] == host or mac and r.get('mac_address') == mac for r in items):
                raise Conflict()
            if len(items) >= 200 or sum(scheduled(r) for r in items) >= 20:
                raise ValueError('monitor_limit')
            method = 'icmp' if icmp else 'snmp'
            value = self.store.validate('inventory', {'name': (data.get('sys_name') or data.get('model') or host)[:80],
                'host': host, 'hostname': data['hostname'][:253], 'mac_address': mac or '',
                'type': data['type'], 'vendor': data['vendor'], 'model': data.get('model', ''), 'methods': [method],
                'monitor_method': method, 'interval': 60, 'profile': 'connectivity' if icmp else 'custom', 'enabled': True,
                'monitor_categories': ['network_status', 'latency'] if icmp else CATEGORIES}, [host])
            revision, settings = db.execute('SELECT revision,payload FROM platform_settings WHERE id=1').fetchone()
            settings = json.loads(settings)
            if host not in settings['allowed_hosts']:
                if len(settings['allowed_hosts']) >= 100:
                    raise ValueError('invalid_hosts')
                settings['allowed_hosts'].append(host)
                db.execute('UPDATE platform_settings SET revision=?,payload=? WHERE id=1',
                           (revision+1,json.dumps(settings)))
            identity = 'inv_' + secrets.token_hex(12)
            try:
                if not icmp:
                    self.vault.save('inventory', identity, {**CredentialVault.EMPTY, 'snmp': profiles[profile]},
                                    actor, transaction=db)
            except CredentialVaultUnavailable:
                raise ValueError('credential_vault_unavailable') from None
            now = time.time()
            db.execute('INSERT INTO objects VALUES(?,?,?,?,?,?)', ('inventory', identity, 1, json.dumps(value), now, now))
            db.execute('UPDATE network_candidates SET approved=? WHERE id=?', (identity, key))
            self.store.audit(db, actor, 'discovery.approve', identity, host)
            return {'ok': True, 'id': identity}
