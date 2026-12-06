"""Read IPv4 ARP neighbors from an authenticated MikroTik SNMP agent."""
import asyncio
import ipaddress
import json
import os

ARP_OID = '1.3.6.1.2.1.4.22.1.2'


async def read(host, profile, networks):
    from pysnmp.hlapi.v3arch.asyncio import (
        ContextData, ObjectIdentity, ObjectType, SnmpEngine, UdpTransportTarget,
        UsmUserData, usmAesCfb128Protocol, usmHMACSHAAuthProtocol,
        usmHMAC192SHA256AuthProtocol, walk_cmd,
    )
    if profile.get('version') != 'v3':
        return {}
    engine = SnmpEngine()
    neighbors = {}
    try:
        async with asyncio.timeout(12):
            target = await UdpTransportTarget.create((host, 161), timeout=1.5, retries=0)
            source = json.loads(os.getenv('NMS_SNMP_SOURCE_MAP', '{}')).get(host)
            if source:
                target.set_local_address((str(ipaddress.IPv4Address(source)), 0))
            auth = UsmUserData(profile['username'], authKey=profile['auth_secret'],
                privKey=profile['privacy_secret'], privProtocol=usmAesCfb128Protocol,
                authProtocol=usmHMAC192SHA256AuthProtocol if profile.get('auth_protocol') == 'sha256' else usmHMACSHAAuthProtocol)
            async for error, status, _, rows in walk_cmd(
                engine, auth, target, ContextData(), ObjectType(ObjectIdentity(ARP_OID)),
                lookupMib=False, lexicographicMode=False, maxRows=128, maxCalls=129,
            ):
                if error or status:
                    break
                for oid, value in rows:
                    host = '.'.join(oid.prettyPrint().split('.')[-4:])
                    if not any(ipaddress.IPv4Address(host) in network for network in networks):
                        continue
                    octets = value.asOctets()
                    if len(octets) == 6 and any(octets) and not octets[0] & 1:
                        neighbors[host] = ':'.join(f'{octet:02X}' for octet in octets)
    except (OSError, TimeoutError, ValueError, AttributeError):
        pass
    finally:
        engine.close_dispatcher()
    return neighbors
