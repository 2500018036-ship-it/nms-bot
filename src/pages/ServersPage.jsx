import { Link } from 'react-router'
import { ServerHierarchy } from '../components/ServerHierarchy'
import {usePlatform} from '../data/platformContext'

import { useState } from 'react'

import { useMonitoring } from '../data/useMonitoring'
import { topologyHostSummary } from '../data/topologyModel'
import { serverHostRows, serverServiceRows } from '../data/serverView'

import { CapabilityNotice, MetricCard, Panel, Tabs } from '../components/ui'

import { HostTable, GuestTable, ContainerTable, ServiceTable, SearchField } from '../components/monitoring'



export function ServersPage() {

  const { snapshot, observedDevices } = useMonitoring(); const { core } = snapshot;const p=usePlatform();const physical=p.inventory.filter((d)=>!d.parent_id&&d.component_kind==='physical'&&['server','hypervisor','container-host'].includes(d.type))

  const [tab, setTab] = useState('hosts'); const [query, setQuery] = useState(''); const [status, setStatus] = useState('all')

  const filter = (rows) => rows.filter((r) => `${r.name} ${r.id} ${r.node || ''} ${r.image || ''} ${r.method || ''}`.toLowerCase().includes(query.toLowerCase()) && (status === 'all' || r.status === status))

  const groups = { hosts: serverHostRows(core.hosts,p.inventory), guests: core.guests, containers: core.containers, services: serverServiceRows(core.services,p.inventory) }; const current = filter(groups[tab])

  const ready = snapshot.checks.length > 0
  const proxmoxReady = core.virtualization?.status === 'UP' && core.virtualization.readonlyVerified

  return <><ServerHierarchy/><div className="d-flex justify-content-end mb-3"><Link className="btn btn-outline-primary" to="/virtualization">Proxmox VE · nodes, VM, LXC, storage</Link></div>

    <div className="row g-3 mb-4"><MetricCard label="Server fisik" value={physical.length} icon="hdd-stack" note={ready ? topologyHostSummary(groups.hosts) : 'Berdasarkan relasi inventaris fisik'} /><MetricCard label="VM / LXC" value={proxmoxReady ? core.guests.length : core.guests.length || '—'} icon="pc-display" note="Hanya guest yang dikembalikan API Proxmox" /><MetricCard label="Container" value={core.containers.length || '—'} icon="box-seam" note="Data monitoring terbatas dari Debian server" /><MetricCard label="Pemeriksaan layanan" value={ready ? groups.services.length : '—'} icon="globe" note="Hanya pemeriksaan yang terikat ke inventaris server" /></div>

    <Tabs value={tab} onChange={(value) => { setTab(value); setQuery(''); setStatus('all') }} items={[{ value: 'hosts', label: 'Host' }, { value: 'guests', label: 'VM / LXC' }, { value: 'containers', label: 'Docker' }, { value: 'services', label: 'Layanan' }]} />

    <Panel title={{ hosts: 'Sumber Daya Host', guests: 'Mesin Virtual dan LXC', containers: 'Container Docker', services: 'Ketersediaan Layanan' }[tab]} subtitle={tab === 'hosts' ? 'Debian menampilkan metrik OS/Docker; Proxmox menampilkan node hypervisor. Relasi Debian ke VMID belum tersedia.' : 'CPU, RAM, disk, health, dan uptime ditampilkan hanya jika tersedia'}>

      <div className="d-flex flex-wrap gap-2 mb-3"><SearchField value={query} onChange={setQuery} label="Cari host atau layanan" placeholder="Nama, ID, node, image…" /><select className="form-select w-auto" aria-label="Filter status resource" value={status} onChange={(e) => setStatus(e.target.value)}><option value="all">Semua status</option>{['UP', 'DOWN', 'DEGRADED', 'UNKNOWN'].map((s) => <option key={s}>{s}</option>)}</select></div>

      {groups[tab].length && !current.length ? <p className="text-muted py-4 text-center">Tidak ada hasil pada filter ini.</p> : tab === 'hosts' ? <HostTable rows={current} devices={observedDevices} /> : tab === 'guests' ? proxmoxReady && !core.guests.length ? <p className="text-muted mb-0">Proxmox terhubung. Belum ada VM atau LXC pada node ini.</p> : <GuestTable rows={current} /> : tab === 'containers' ? <ContainerTable rows={current} /> : <ServiceTable rows={current} />}

    </Panel>

    <CapabilityNotice title="Akses observasi">Tidak tersedia aksi start/stop VM, restart container, atau perubahan layanan. CPU Docker dapat melewati 100% pada host multicore. Health yang tidak dikonfigurasi tidak disamakan dengan aplikasi sehat.</CapabilityNotice>

  </>

}
