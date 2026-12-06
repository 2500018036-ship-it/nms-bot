"""Topology evidence from read-only LLDP, ARP and bridge forwarding MIBs."""
from collections import defaultdict
import ipaddress
import re


def mac(value):
    text = value.prettyPrint().removeprefix('0x').replace(':', '').replace('-', '')
    if not re.fullmatch(r'[A-Fa-f0-9]{12}', text):
        try:
            text = value.asOctets().hex()
        except AttributeError:
            return ''
    if len(text) != 12 or text == '000000000000' or int(text[:2], 16) & 1:
        return ''
    return ':'.join(text[i:i+2].upper() for i in range(0, 12, 2))


async def collect(engine, auth, address, interfaces, kind):
    from pysnmp.hlapi.v3arch.asyncio import ContextData, ObjectIdentity, ObjectType, walk_cmd

    async def table(base):
        found = {}
        async for error, status, _, bindings in walk_cmd(
            engine, auth, address, ContextData(), ObjectType(ObjectIdentity(base)),
            lookupMib=False, lexicographicMode=False, maxRows=128, maxCalls=129,
        ):
            if error or status:
                break
            for oid, value in bindings:
                found[oid.prettyPrint().removeprefix(base + '.')] = value
        return found

    ports = {i['index']: i['name'] for i in interfaces}
    by_name = set(ports.values())
    local = await table('1.0.8802.1.1.2.1.3.7.1.3')
    remote = await table('1.0.8802.1.1.2.1.4.1.1.9')
    chassis = await table('1.0.8802.1.1.2.1.4.1.1.5')
    neighbors = [{'protocol': 'LLDP-local', 'mac': own} for own in sorted({mac(value) for value in local.values()} - {''})]
    for index in remote.keys() | chassis.keys():
        parts = index.split('.')
        local_id = local.get(parts[-2]) if len(parts) == 3 else None
        name = local_id.prettyPrint() if local_id is not None else ''
        if name in by_name:
            identity = remote.get(index)
            hardware = chassis.get(index)
            neighbors.append({'protocol': 'LLDP', 'port': name, 'name': identity.prettyPrint()[:128] if identity is not None else '',
                              'mac': (mac(hardware) if hardware is not None else '') or (mac(identity) if identity is not None else '')})
    if kind == 'router':
        for key, identity in (await table('1.3.6.1.2.1.4.22.1.2')).items():
            parts = key.split('.')
            address = '.'.join(parts[-4:])
            if len(parts) != 5 or not parts[0].isdigit():
                continue
            name = ports.get(int(parts[0]))
            hardware = mac(identity)
            if name and hardware:
                vlan = re.match(r'^vlan([0-9]+)(?:[-_ ]|$)', name, re.IGNORECASE)
                neighbors.append({'protocol': 'ARP', 'port': name, 'host': str(ipaddress.IPv4Address(address)),
                                  'mac': hardware, 'vlan': int(vlan[1]) if vlan else None})
    elif kind == 'switch':
        bridge_ports = await table('1.3.6.1.2.1.17.1.4.1.2')
        fdb = defaultdict(set)
        for key, bridge_port in (await table('1.3.6.1.2.1.17.7.1.2.2.1.2')).items():
            parts = key.split('.')
            index = bridge_ports.get(bridge_port.prettyPrint())
            if len(parts) != 7 or index is None:
                continue
            name = ports.get(int(index.prettyPrint()))
            if name:
                hw = ':'.join(f'{int(part):02X}' for part in parts[1:])
                fdb[hw, int(parts[0])].add(name)
        neighbors.extend({'protocol': 'FDB', 'port': next(iter(names)), 'mac': hw, 'vlan': vlan}
                         for (hw, vlan), names in fdb.items() if len(names) == 1)
    return neighbors[:160]
