const liveId = (vlan, mac) => 'client_live_' + vlan + '_' + mac.replaceAll(':', '').toLowerCase()
export const isLiveClientId = (id) => typeof id === 'string' && id.startsWith('client_live_')

export function topologyClients(graph, topology, inventory) {
  if (!graph?.nodes.length) return []
  const items = new Map(inventory.map((item) => [item.id, item]))
  const anchors = new Map(graph.nodes.map((node) => [items.get(node.device_id)?.host, node]))
  const observations = (topology.observations || []).filter((sample) => anchors.has(sample.host) && !sample.stale)
  const backbone = graph.nodes.map((node) => items.get(node.device_id)).filter(Boolean)
  const knownHosts = new Set(backbone.map((item) => item.host))
  const knownMacs = new Set(backbone.map((item) => item.mac_address?.toUpperCase()).filter(Boolean))
  for (const sample of observations) {
    for (const row of sample.rows) {
      if (row.protocol === 'ARP' && knownHosts.has(row.host) && row.mac) knownMacs.add(row.mac)
    }
  }
  const clients = new Map()
  for (const protocol of ['ARP', 'FDB']) {
    for (const sample of observations) {
      for (const row of sample.rows) {
        if (row.protocol !== protocol || ![10, 30].includes(row.vlan)
            || !/^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(row.mac) || knownMacs.has(row.mac)) continue
        const id = liveId(row.vlan, row.mac)
        let client = clients.get(id)
        if (protocol === 'ARP') {
          if (!row.host || knownHosts.has(row.host)) continue
          if (!client) {
            client = { id, vlan: row.vlan, mac: row.mac, addresses: new Set(), arpPort: row.port,
              anchor: anchors.get(sample.host), sampled: sample.sampled }
            clients.set(id, client)
          }
          client.addresses.add(row.host)
        } else if (row.port && !/^po\d+$/i.test(row.port)) {
          if (!client) {
            client = { id, vlan: row.vlan, mac: row.mac, addresses: new Set(), anchor: anchors.get(sample.host) }
            clients.set(id, client)
          }
          client.anchor = anchors.get(sample.host)
          client.switchPort = row.port
          client.switchSource = sample.sourceId
          const portMacs = new Set(sample.rows.filter((entry) => entry.protocol === 'FDB' && entry.port === row.port).map((entry) => entry.mac))
          client.portUnique = portMacs.size === 1
          client.sampled = Math.min(client.sampled ?? sample.sampled, sample.sampled)
        }
      }
    }
  }
  return [...clients.values()].map((client) => {
    const addresses = [...client.addresses].sort()
    const isLocal = client.addresses.has(topology.localClientIp)
    return { ...client, addresses, isLocal, ip: isLocal ? topology.localClientIp : addresses[0] || '' }
  }).sort((a, b) => a.vlan - b.vlan || Number(b.isLocal) - Number(a.isLocal) || a.mac.localeCompare(b.mac))
}

export function clientPortMotion(client, traffic) {
  if (!client?.switchSource || !client.portUnique) return null
  const port = traffic.find((row) => row.sourceId === client.switchSource && row.name === client.switchPort && !row.stale)
  if (!port || !(port.tx > 0 || port.rx > 0)) return null
  return { forward: port.tx, reverse: port.rx }
}

export function clientOverlay(graph, clients) {
  if (!graph || !clients.length) return graph
  const offsets = new Map()
  const nodes = []
  const links = []
  for (const client of clients.slice(0, 32)) {
    const index = offsets.get(client.vlan) || 0
    offsets.set(client.vlan, index + 1)
    const direction = client.vlan === 10 ? -1 : 1
    const name = client.isLocal ? 'Laptop ini' : 'Klien VLAN ' + client.vlan
    nodes.push({ id: client.id, name: [name, client.ip || 'IP belum diketahui', client.mac].join('\n'),
      kind: client.isLocal ? 'laptop' : 'computer', x: client.anchor.x + direction * (245 + Math.floor(index / 6) * 245),
      y: client.anchor.y + 130 + (index % 6) * 125, width: 160, height: 48 })
    links.push({ id: client.id + '_link', source: client.anchor.id, target: client.id,
      type: 'Logical', label: ['VLAN ' + client.vlan, client.switchPort].filter(Boolean).join(' · ') })
  }
  return { ...graph, nodes: [...graph.nodes, ...nodes], links: [...graph.links, ...links] }
}
