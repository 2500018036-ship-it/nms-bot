const serverTypes = new Set(['server', 'hypervisor', 'container-host'])
const nativeServerTargets = new Set(['server_r710', 'proxmox_resources', 'debian', 'docker'])

function serverScope(inventory = []) {
  const devices = new Map(inventory.map((item) => [item.id, item]))
  const related = new Set()
  for (const item of inventory) {
    let current = item
    for (let depth = 0; current && depth < 8; depth += 1) {
      if (serverTypes.has(current.type)) { related.add(item.id); break }
      current = current.parent_id ? devices.get(current.parent_id) : null
    }
  }
  const targets = new Set([...related].map((id) => 'inventory_' + id))
  const hosts = new Set(inventory.filter((item) => related.has(item.id) && item.host).map((item) => item.host))
  return { targets, hosts }
}

export function serverHostRows(rows = [], inventory = []) {
  const { targets, hosts } = serverScope(inventory)
  return rows.filter((row) => nativeServerTargets.has(row.sourceId) || targets.has(row.sourceId) || hosts.has(row.host))
}

export function serverServiceRows(services = [], inventory = []) {
  const { targets, hosts } = serverScope(inventory)
  return services.filter((row) => nativeServerTargets.has(row.sourceId) || targets.has(row.sourceId) || hosts.has(row.host))
}
