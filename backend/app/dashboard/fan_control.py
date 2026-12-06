"""Read hardware over SNMPv3 and send whitelisted actions over pinned SSH."""
import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import threading
import time
import zlib

from app.dashboard.permissions import permissions, require

TOKEN = 'theaz-fan'
LINE_OID = '1.3.6.1.4.1.8072.1.3.2.4.1.2.' + '.'.join(
    map(str, (len(TOKEN), *TOKEN.encode()))
)
MAX_AGE = 25
SPEEDS = tuple(range(20, 101, 10))


async def telemetry(host, asset):
    from pysnmp.hlapi.v3arch.asyncio import (
        ContextData, ObjectIdentity, ObjectType, SnmpEngine, UdpTransportTarget,
        UsmUserData, usmAesCfb128Protocol, usmHMACSHAAuthProtocol, walk_cmd,
    )

    engine = SnmpEngine()
    try:
        auth = UsmUserData(
            os.environ['FAN_SNMP_USER'], authKey=os.environ['FAN_SNMP_AUTH'],
            privKey=os.environ['FAN_SNMP_PRIV'], authProtocol=usmHMACSHAAuthProtocol,
            privProtocol=usmAesCfb128Protocol,
        )
        address = await UdpTransportTarget.create(
            (host, int(os.getenv('FAN_SNMP_PORT', '161'))), timeout=1.5, retries=0,
        )
        lines = []
        async for error, status, _, bindings in walk_cmd(
            engine, auth, address, ContextData(), ObjectType(ObjectIdentity(LINE_OID)),
            lookupMib=False, lexicographicMode=False, maxRows=64, maxCalls=65,
        ):
            if error or status:
                return {'connection': 'offline'}
            for oid, value in bindings:
                if oid.prettyPrint() != f'{LINE_OID}.{len(lines) + 1}':
                    return {'connection': 'online', 'reason': 'sample_invalid'}
                lines.append(value.asOctets().decode('ascii'))
    finally:
        engine.close_dispatcher()
    wire = ''.join(lines[1:]).encode()
    if len(lines) < 2 or hashlib.sha256(wire).hexdigest() != lines[0]:
        return {'connection': 'online', 'reason': 'sample_invalid'}
    decoder = zlib.decompressobj()
    sample = json.loads(decoder.decompress(base64.b64decode(wire, validate=True), 256_000))
    if not decoder.eof or decoder.unused_data or sample['asset_id'] != asset:
        return {'connection': 'online', 'reason': 'sample_invalid'}
    if not 0 <= time.time() - sample['at'] <= MAX_AGE:
        return {'connection': 'online', 'reason': 'sample_stale'}
    return {'connection': 'online', 'sample': sample}


async def control(host, payload):
    import asyncssh

    port = int(os.getenv('FAN_SSH_PORT', '22'))
    async with asyncssh.connect(
        host, port, username='theaz-fan', config=None, agent_path=None,
        known_hosts=str(Path(os.environ['FAN_SSH_KNOWN_HOSTS'])),
        client_keys=[str(Path(os.environ['FAN_SSH_KEY']))], preferred_auth='publickey',
    ) as connection:
        result = await connection.run(
            'theaz-fan-control', input=json.dumps(payload) + '\n', check=True,
        )
        return json.loads(result.stdout)


class FanControl:
    def __init__(self, store):
        self.store = store
        self.lock = threading.Lock()

    @staticmethod
    def target():
        return os.getenv('FAN_PROXMOX_HOST'), os.getenv('FAN_ASSET_ID')

    async def read_snmp(self, host, asset):
        try:
            return await asyncio.wait_for(telemetry(host, asset), 5)
        except Exception:
            return {'connection': 'unknown', 'reason': 'snmp_unavailable'}

    async def ipmi(self, host, asset, action, speed=None):
        request = {'asset_id': asset, 'action': action}
        if action == 'manual':
            request['speed'] = speed
        try:
            return await asyncio.wait_for(control(host, request), 23 if action != 'status' else 12)
        except Exception:
            return {'connection': 'unknown', 'mode': 'unknown', 'result': 'control_unavailable'}

    async def status(self, host, asset):
        snmp, ipmi = await asyncio.gather(
            self.read_snmp(host, asset), self.ipmi(host, asset, 'status'),
        )
        return {'snmp': snmp, 'ipmi': ipmi}

    def get(self, session):
        require(session, 'monitor.read')
        host, asset = self.target()
        response = {'configured': bool(host and asset), 'can_control': 'fan.manage' in permissions(session)}
        if host and asset:
            response.update(asyncio.run(self.status(host, asset)))
        return response

    def post(self, body, session):
        actor = require(session, 'fan.manage')
        action = body.get('action')
        speed = body.get('speed')
        if (action not in ('manual', 'auto', 'emergency')
                or set(body) != ({'action', 'speed', 'confirmed'} if action == 'manual' else {'action'})
                or action == 'manual' and (body['confirmed'] is not True
                                           or type(speed) is not int or speed not in SPEEDS)):
            raise ValueError('invalid_fan_action')
        host, asset = self.target()
        if not host or not asset:
            return {'result': 'not_configured'}
        if not self.lock.acquire(blocking=False):
            return {'result': 'busy'}
        try:
            detail = f'{action} {speed}%' if action == 'manual' else action
            self.store.log(actor, 'fan.request', asset, detail)
            sample = asyncio.run(self.read_snmp(host, asset)).get('sample', {}) if action == 'manual' else {}
            if action == 'manual' and sample.get('health') != 'ok':
                outcome = {'result': 'unsafe'}
            else:
                outcome = asyncio.run(self.ipmi(host, asset, action, speed))
            self.store.log(actor, 'fan.result', asset, f'{detail}: {outcome["result"]}')
            return outcome
        finally:
            self.lock.release()
