import { test } from 'node:test'
import assert from 'node:assert/strict'
import { topologyClients, clientOverlay, clientPortMotion } from '../src/data/topologyClients.js'

test('VLAN clients appear from current ARP/FDB without editing the saved topology', () => {
  const graph = { nodes: [
    { id: 'router', device_id: 'router-inv', x: 400, y: 100 },
    { id: 'switch', device_id: 'switch-inv', x: 400, y: 280 },
  ], links: [] }
  const inventory = [
    { id: 'router-inv', host: '192.168.10.1' },
    { id: 'switch-inv', host: '192.168.10.26' },
  ]
  const laptop = 'C8:4D:44:29:BB:32'
  const guest = '02:00:00:00:00:30'
  const arp = { host: '192.168.10.1', sampled: 100, rows: [
    { protocol: 'ARP', vlan: 10, mac: laptop, host: '192.168.10.2', port: 'vlan10-management' },
    { protocol: 'ARP', vlan: 10, mac: laptop, host: '192.168.10.200', port: 'vlan10-management' },
    { protocol: 'ARP', vlan: 30, mac: guest, host: '192.168.30.123', port: 'vlan30-client' },
  ] }
  const fdb = { host: '192.168.10.26', sampled: 101, rows: [
    { protocol: 'FDB', vlan: 10, mac: laptop, port: 'fa1' },
    { protocol: 'FDB', vlan: 30, mac: guest, port: 'fa4' },
  ] }
  const topology = { localClientIp: '192.168.10.200', observations: [arp, fdb] }
  const clients = topologyClients(graph, topology, inventory)
  assert.deepEqual(clients.map(({ ip, vlan, switchPort }) => [ip, vlan, switchPort]),
    [['192.168.10.200', 10, 'fa1'], ['192.168.30.123', 30, 'fa4']])
  assert.equal(clientOverlay(graph, clients).links.length, 2)
  assert.equal(graph.links.length, 0)
  const early = topologyClients(graph, { ...topology, observations: [fdb] }, inventory)
  assert.equal(early.find((client) => client.vlan === 30).ip, '')
  assert.deepEqual(topologyClients(graph, { observations: [{ ...arp, stale: true }] }, inventory), [])
})

test('client animation uses fresh directional counters from its own switch port', () => {
  const laptop = { switchPort: 'fa1', switchSource: 'cisco', portUnique: true }
  const counters = [{ sourceId: 'cisco', name: 'fa1', rx: 400, tx: 1900 }]
  assert.deepEqual(clientPortMotion(laptop, counters), { forward: 1900, reverse: 400 })
  assert.equal(clientPortMotion({ ...laptop, portUnique: false }, counters), null)
  assert.equal(clientPortMotion(laptop, [{ ...counters[0], stale: true }]), null)
})
