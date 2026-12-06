export function monitoringTargetName(row = {}) {
  if (row.name) return row.name
  const known = {
    debian: 'Server Linux', docker: 'Docker', proxmox_resources: 'Proxmox VE', server_r710: 'Dell PowerEdge R710',
    mikrotik_system: 'MikroTik RouterOS', mikrotik_interfaces: 'Interface MikroTik', mikrotik_network: 'Jaringan MikroTik',
    mikrotik_vlan: 'VLAN MikroTik', mikrotik_routes: 'Routing MikroTik', cisco_sf200: 'Cisco Switch', wireguard: 'WireGuard',
  }
  if (known[row.id]) return known[row.id]
  if (String(row.id || '').startsWith('inventory_')) return row.host || 'Perangkat terdaftar'
  return String(row.id || 'Target monitoring').replace(/^service_/, '').replaceAll('_', ' ').replaceAll('-', ' ')
}
