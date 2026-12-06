import test from 'node:test'
import assert from 'node:assert/strict'
import { serverHostRows, serverServiceRows } from '../src/data/serverView.js'

const inventory = [
  { id: 'inv_server', name: 'pve', host: '192.168.20.20', type: 'hypervisor' },
  { id: 'inv_service', name: 'Proxmox GUI', host: '192.168.20.20', type: 'service', parent_id: 'inv_server' },
  { id: 'inv_router', name: 'MikroTik Router-Core', host: '192.168.10.1', type: 'router' },
]

test('server host view excludes network devices even when they publish CPU and disk metrics', () => {
  const rows = [
    { id: 'router', sourceId: 'inventory_inv_router', host: '192.168.10.1' },
    { id: 'server', sourceId: 'inventory_inv_server', host: '192.168.20.20' },
    { id: 'node', sourceId: 'proxmox_resources', host: '192.168.20.20' },
  ]
  assert.deepEqual(serverHostRows(rows, inventory).map((row) => row.id), ['server', 'node'])
})

test('server service view keeps server children and excludes router checks', () => {
  const rows = [
    { id: 'router-ping', sourceId: 'inventory_inv_router', host: '192.168.10.1' },
    { id: 'server-ping', sourceId: 'inventory_inv_server', host: '192.168.20.20' },
    { id: 'server-gui', sourceId: 'inventory_inv_service', host: '192.168.20.20' },
  ]
  assert.deepEqual(serverServiceRows(rows, inventory).map((row) => row.id), ['server-ping', 'server-gui'])
})
