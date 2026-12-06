import { useEffect, useState } from 'react'
import { NavLink, useParams } from 'react-router'
import { Badge, Panel, formatTime } from '../components/ui'
import { HistoryChart, TrafficChart } from '../components/HistoryChart'
import { GuestTable } from '../components/monitoring'
import { formatBps, formatBytes, formatUptime } from '../data/format'
import { client } from '../data/monitoringContext'
import { useMonitoring } from '../data/useMonitoring'
import { FanControlPage } from './FanControlPage'
import { ServersPage } from './ServersPage'

const sections = [
  ['', 'Ringkasan'], ['hardware', 'Perangkat Keras'], ['storage', 'Penyimpanan'],
  ['system', 'Sistem'], ['network', 'Jaringan'],
  ['fans', 'Pemantauan Kipas'], ['events', 'Peringatan & Kejadian'],
]
const systemMetrics = ['cpu', 'memory', 'swap']
const tempMetrics = ['temperature']
const tones = { Normal: 'UP', Warning: 'WARNING', Critical: 'CRITICAL' }
const value = (number, unit = '') => number == null ? 'Tidak tersedia' : String(number) + unit
const bytes = (number) => number == null ? 'Tidak tersedia' : formatBytes(number)
const rate = (number) => number == null ? 'Tidak tersedia' : formatBps(number)
const percent = (used, total) => used != null && total > 0 ? (100 * used / total).toFixed(1) + '%' : 'Tidak tersedia'
const threshold = (metric, warn, critical = Infinity) => metric == null ? 'Tidak tersedia' : metric >= critical ? 'Kritis' : metric >= warn ? 'Perlu perhatian' : 'Normal'
const healthLabels = { Normal:'Normal', Warning:'Perlu perhatian', Critical:'Kritis', 'Tidak tersedia':'Tidak tersedia' }

function Health({ state }) {
  return <Badge status={tones[state] || 'UNKNOWN'}>{healthLabels[state] || state || 'Tidak tersedia'}</Badge>
}
function linkState(state) {
  const labels = { up:'Aktif', UP:'Berfungsi', down:'Terputus', DOWN:'Tidak merespons', ONLINE:'Aktif', OFFLINE:'Tidak aktif', DEGRADED:'Perlu diperiksa', UNKNOWN:'Belum diketahui' }
  return labels[state] || state || 'Tidak tersedia'
}

function Table({ headers, rows, empty = 'Data monitoring belum tersedia.' }) {
  if (!rows.length) return <p className="text-muted mb-0">{empty}</p>
  return <div className="table-responsive"><table className="table align-middle mb-0">
    <thead><tr>{headers.map((label) => <th key={label} scope="col">{label}</th>)}</tr></thead>
    <tbody>{rows.map(([key, ...cells]) => <tr key={key}>
      {cells.map((cell, index) => index === 0 ? <th key={index} scope="row">{cell}</th> : <td key={index}>{cell ?? 'Tidak tersedia'}</td>)}
    </tr>)}</tbody>
  </table></div>
}

function Hardware({ sample, history }) {
  const hardware = sample?.hardware
  const fan = sample?.fan
  const sensors = fan?.sensors || []
  const cores = sensors.filter((sensor) => sensor.source === 'coretemp' && sensor.value != null)
  const max = cores.length ? Math.max(...cores.map((sensor) => sensor.value)) : null
  const board = sensors.find((sensor) => /planar temp|system board temp/i.test(sensor.name) && sensor.value != null)
  const inlet = sensors.find((sensor) => /ambient temp|inlet temp/i.test(sensor.name) && sensor.value != null)
  const power = hardware?.power || []
  const sensorHealth = { ok: 'Normal', warning: 'Warning', critical: 'Critical' }
  const fail = (entry) => entry?.detail ? /presence detected|fully redundant/i.test(entry.detail) && entry.status === 'ok' ? 'Normal' : 'Critical' : 'Tidak tersedia'
  const psus = ['10.1', '10.2'].map((id, index) => {
    const reading = power.find((entry) => entry.entity === id)
    return ['psu'+index, 'Catu daya '+(index+1)+' (PSU)', powerDetail(reading), <Health state={fail(reading)} />]
  })
  const redundancy = power.find((row) => /redundancy/i.test(row.name))
  const intrusion = hardware?.intrusion?.find((row) => /intrusion/i.test(row.name))
  const ac = sensors.find((sensor) => /(?:\bac\b.*input|input.*\bac\b)/i.test(sensor.name) && sensor.value != null)
  return <>
    <Panel title="Sensor hardware" subtitle="IPMI, coretemp, dan EDAC · via SNMPv3">
      <Table headers={['Sensor', 'Pembacaan', 'Status']} rows={[
        ['cpu','Temperatur CPU tertinggi', value(max,' °C'), <Health state={max == null ? 'Tidak tersedia' : cores.some((x)=>x.severity==='critical') ? 'Critical' : cores.some((x)=>x.severity==='warning') ? 'Warning' : 'Normal'} />],
        ...psus,
        ['ac','Masukan daya listrik (AC)', ac ? value(ac.value, ' '+ac.unit) : 'Tidak tersedia', <Health state={sensorHealth[ac?.severity]} />],
        ['red','Cadangan catu daya',redunDetail(redundancy), <Health state={fail(redundancy)} />],
        ['board','Temperatur papan sistem',value(board?.value,' °C'), <Health state={sensorHealth[board?.severity]} />],
        ['inlet','Temperatur udara masuk',value(inlet?.value,' °C'), <Health state={sensorHealth[inlet?.severity]} />],
        ['ram','Pemakaian RAM',value(sample?.system?.memory,'%'),<Health state={threshold(sample?.system?.memory,85,95)} />],
        ['ecc','Kesalahan memori ECC',hardware?.ecc_corrected == null && hardware?.ecc_uncorrected == null ? 'Tidak tersedia' : `${value(hardware.ecc_corrected)} terkoreksi · ${value(hardware.ecc_uncorrected)} tidak terkoreksi`, <Health state={hardware?.ecc_uncorrected > 0 ? 'Critical' : hardware?.ecc_corrected > 0 ? 'Warning' : hardware?.ecc_uncorrected == null ? 'Tidak tersedia' : 'Normal'} />],
        ['intrusion','Alarm casing server',intrusionDetail(intrusion), <Health state={intrusion?.detail ? /deassert/i.test(intrusion.detail) ? 'Normal' : 'Critical' : intrusion?.status === 'ok' ? 'Normal' : 'Tidak tersedia'} />],
        ['health','Kesehatan perangkat keras', sensorHealth[fan?.health] || 'Tidak tersedia', <Health state={sensorHealth[fan?.health]} />],
      ]} />
    </Panel>
    <Panel title="Pembacaan daya tambahan · IPMI">
      <Table headers={['Sensor IPMI', 'Pembacaan', 'Status']} rows={sensors
        .filter((sensor) => ['amps', 'volts'].includes(String(sensor.unit).toLowerCase()) && sensor.value != null)
        .map((sensor, index) => [
          `power-${sensor.id || index}`, sensor.name, value(sensor.value, sensor.unit ? ' '+sensor.unit : ''),
          <Health state={sensor.severity === 'ok' ? 'Normal' : sensor.severity === 'warning' ? 'Warning' : sensor.severity === 'critical' ? 'Critical' : 'Tidak tersedia'} />,
        ])} empty="Sensor IPMI belum melaporkan nilai listrik." />
      <p className="small text-muted mt-2 mb-0">Nama sensor mengikuti laporan perangkat. NMS tidak menebak fungsi sensor yang belum dikenali.</p>
    </Panel>
    <Panel title="Histori temperatur CPU"><HistoryChart points={history} metrics={tempMetrics} kind="temperature" /></Panel>
  </>
}

function powerDetail(entry) {
  if (!entry?.detail) return 'Tidak tersedia'
  if (/presence detected/i.test(entry.detail)) return 'Catu daya terpasang'
  return entry.detail.replace(/power supply/i, 'catu daya').replace(/failure detected/i, 'gangguan terdeteksi')
}
function redunDetail(entry) {
  if (!entry?.detail) return 'Tidak tersedia'
  if (/fully redundant/i.test(entry.detail)) return 'Cadangan daya tersedia'
  return entry.detail.replace(/redundancy/i, 'cadangan daya').replace(/lost/i, 'hilang')
}
function intrusionDetail(entry) {
  if (!entry) return 'Tidak tersedia'
  if (/deassert/i.test(entry.detail || '')) return 'Tidak ada alarm casing aktif'
  if (entry.detail) return 'Alarm casing terdeteksi'
  return entry.status === 'ok' ? 'Tidak ada alarm casing aktif' : 'Tidak tersedia'
}

function Storage({ sample, proxmox }) {
  const storage = sample?.storage
  return <>
    <Panel title="Disk fisik · SMART">
      <Table headers={['Disk', 'Kapasitas', 'Temperatur', 'SMART', 'Baca/s', 'Tulis/s', 'Aktivitas', 'Kesehatan']} rows={(storage?.disks || []).map((disk) => [
        disk.name, [disk.name, disk.model].filter(Boolean).join(' · '), bytes(disk.capacity), value(disk.temperature,' °C'),
        disk.smart == null ? 'Tidak tersedia' : disk.smart ? 'Lulus' : 'Gagal',
        bytes(disk.read_bytes_rate), bytes(disk.write_bytes_rate),
        disk.activity_ms_rate == null ? 'Tidak tersedia' : (disk.activity_ms_rate/10).toFixed(1)+'%',
        <Health state={disk.smart === false ? 'Critical' : threshold(disk.temperature,55,65) !== 'Tidak tersedia' ? threshold(disk.temperature,55,65) : disk.smart === true ? 'Normal' : 'Tidak tersedia'} />,
      ])} />
    </Panel>
    <Panel title="Kapasitas penyimpanan Proxmox">
      <Table headers={['Penyimpanan', 'Terpakai', 'Kapasitas total', 'Pemakaian', 'Status']} rows={proxmox.map((disk) => [
        disk.id, disk.name, bytes(disk.used), bytes(disk.total), value(disk.percent,'%'),
        <Health state={disk.status === 'UP' ? threshold(disk.percent,85,95) : 'Tidak tersedia'} />,
      ])} />
    </Panel>
    <Panel title="RAID dan ZFS">
      <Table headers={['RAID atau pool penyimpanan', 'Kondisi', 'Status']} rows={[
        ...(storage?.raid || []).map((row) => ['md'+row.name, row.name, linkState(row.status), <Health state={row.degraded == null ? 'Tidak tersedia' : row.degraded ? 'Critical' : 'Normal'} />]),
        ...(storage?.pools || []).map((row) => ['zfs'+row.name, row.name, linkState(row.status), <Health state={row.status === 'ONLINE' ? 'Normal' : 'Critical'} />]),
      ]} empty="Data RAID atau pool ZFS belum tersedia. Status RAID hardware memerlukan data dari pengendali disk." />
    </Panel>
  </>
}

function System({ sample, history, core }) {
  const sys = sample?.system
  const disks = sample?.storage?.disks || []
  const diskRate = (key) => disks.length && disks.every((disk) => disk[key] != null) ? disks.reduce((sum,disk)=>sum+disk[key],0) : null
  return <>
    <Panel title="Resource Linux dan Proxmox">
      <Table headers={['Metrik', 'Pembacaan']} rows={[
        ['cpu','Pemakaian CPU',value(sys?.cpu,'%')], ['load','Rata-rata beban sistem (1 / 5 / 15 menit)',sys?.load?.join(' / ')],
        ['ram','RAM',sys?.ram_total == null ? 'Tidak tersedia' : `${bytes(sys.ram_used)} / ${bytes(sys.ram_total)} · ${percent(sys.ram_used,sys.ram_total)}`],
        ['swap','Memori swap',sys?.swap_total == null ? 'Tidak tersedia' : `${bytes(sys.swap_used)} / ${bytes(sys.swap_total)}`],
        ['io-r','Data baca disk',diskRate('read_bytes_rate') == null ? 'Tidak tersedia' : bytes(diskRate('read_bytes_rate'))+' /detik'],
        ['io-w','Data tulis disk',diskRate('write_bytes_rate') == null ? 'Tidak tersedia' : bytes(diskRate('write_bytes_rate'))+' /detik'],
        ['uptime','Lama server aktif',sys?.uptime == null ? 'Tidak tersedia' : formatUptime(sys.uptime)],
        ['pve','Layanan akses Proxmox (pveproxy)',sys?.proxmox_service === 'active' ? 'Berjalan' : sys?.proxmox_service === 'inactive' ? 'Berhenti' : sys?.proxmox_service || 'Tidak tersedia'],
      ]} />
    </Panel>
    <Panel title="Histori CPU, RAM, dan swap"><HistoryChart points={history} metrics={systemMetrics} /></Panel>
    <Panel title="Mesin virtual dan container LXC">{core.virtualization?.status === 'UP' && !core.guests.length
      ? <p className="text-muted mb-0">Sambungan Proxmox berfungsi. Belum ada mesin virtual atau container LXC.</p> : <GuestTable rows={core.guests} />}</Panel>
  </>
}

function Network({ sample, history }) {
  const data = sample?.network
  return <>
    <Panel title="Antarmuka jaringan Linux" subtitle="Kecepatan RX/TX dihitung dari perubahan pembacaan. Jumlah error dan paket yang dibuang dihitung sejak server menyala.">
      <Table headers={['Antarmuka','Status','Kecepatan link','Data diterima','Data dikirim','Error terima / kirim','Paket terbuang terima / kirim']} rows={(data?.interfaces || []).map((row) => [
        row.name, row.name, linkState(row.status), rate(row.speed_mbps == null ? null : row.speed_mbps*1000000),
        rate(row.rx_bytes_rate), rate(row.tx_bytes_rate),
        `${value(row.rx_errors)} / ${value(row.tx_errors)}`, `${value(row.rx_dropped)} / ${value(row.tx_dropped)}`,
      ])} />
    </Panel>
    <Panel title="Riwayat trafik jaringan gabungan"><TrafficChart points={history} /></Panel>
    <Panel title="Bonding jaringan dan LACP">
      {(data?.bonds || []).map((bond) => <section key={bond.name} className="mb-3">
        <h3 className="h6">{bond.name} · {bond['Bonding Mode'] || 'Mode tidak diketahui'}</h3>
        <p className="small text-muted">Status link: {linkState(bond['MII Status'])} · Kecepatan pemeriksaan LACP: {bond['LACP rate'] || 'Tidak tersedia'} · Alamat perangkat pasangan: {bond['Partner Mac Address'] || 'Tidak tersedia'}</p>
        <Table headers={['Antarmuka anggota','Status link','Kecepatan','Grup','Jumlah kegagalan link']} rows={bond.slaves.map((port) => [
          port.name,port.name,linkState(port['MII Status']),port.Speed,port['Aggregator ID'],port['Link Failure Count'],
        ])} />
      </section>)}
      {!data?.bonds?.length && <p className="text-muted mb-0">Informasi bonding belum dilaporkan.</p>}
    </Panel>
  </>
}

export function ServerMonitoringPage() {
  const section = useParams().section || ''
  const { snapshot } = useMonitoring()
  const [data, setData] = useState(null)
  const [error, setError] = useState(false)
  useEffect(() => {
    if (section === 'fans') return
    const controller = new AbortController()
    let timer
    async function poll() {
      try {
        const response = await client.serverMonitoring(controller.signal)
        if (!controller.signal.aborted) { setData(response); setError(false) }
      } catch {
        if (!controller.signal.aborted) setError(true)
      } finally {
        if (!controller.signal.aborted) timer = setTimeout(poll, 12000)
      }
    }
    void poll()
    return () => { controller.abort(); clearTimeout(timer) }
  }, [section])
  const sample = data?.sample
  const history = data?.history || []
  const core = snapshot.core
  return <>
    <Panel title="Dell PowerEdge R710" subtitle={section === 'fans' ? 'Pengaturan kipas melalui IPMI · pembacaan sensor melalui SNMP' : `Pembacaan sistem Linux ${formatTime(sample?.at)} · sensor IPMI ${formatTime(sample?.fan?.at)}`}>
      <nav className="nav nav-pills gap-1 flex-wrap" aria-label="Server & Layanan">
        {sections.map(([route,label]) => <NavLink key={label} end to={route ? '/servers/'+route : '/servers'}
          className={({ isActive }) => 'nav-link' + (isActive ? ' active' : '')}>{label}</NavLink>)}
      </nav>
    </Panel>
    {section !== 'fans' && error && <p className="alert alert-warning" role="alert">API monitoring server belum dapat diakses.</p>}
    {section === '' && <>
      <Panel title="Status server" subtitle={`Dell PowerEdge R710 · Proxmox ${sample?.hostname || 'Tidak tersedia'} · Pembacaan ${formatTime(sample?.at)}`}>
        <div className="d-flex flex-wrap gap-2 mb-2">
          <Health state={sample?.connections?.snmp === 'online' ? 'Normal' : sample ? 'Warning' : 'Tidak tersedia'} />
          <span className="small text-muted align-self-center">Metrik Linux melalui SNMPv3</span>
          <Health state={sample?.connections?.sensor_telemetry === 'online' ? 'Normal' : sample ? 'Warning' : 'Tidak tersedia'} />
          <span className="small text-muted align-self-center">Sensor IPMI dibaca melalui SNMP</span>
        </div>
        <Health state={sample?.health} />
        <ul className="mt-2 mb-0">{(sample?.issues || []).map((item) => <li key={item.label}>{healthLabels[item.severity] || item.severity} · {item.label}</li>)}</ul>
      </Panel>
      <ServersPage />
    </>}
    {section === 'hardware' && <Hardware sample={sample} history={history} />}
    {section === 'storage' && <Storage sample={sample} proxmox={core.storage || []} />}
    {section === 'system' && <System sample={sample} history={history} core={core} />}
    {section === 'network' && <Network sample={sample} history={history} />}
    {section === 'fans' && <FanControlPage />}
    {section === 'events' && <Panel title="Peringatan dan Kejadian Server" subtitle="Gangguan dan pemulihan server. Pemberitahuan mengikuti pengaturan Telegram NMS.">
      <Table headers={['Waktu','Kejadian','Status']} rows={(data?.events || []).map((row, i) => [
        row.time+'-'+i, formatTime(row.time), (row.kind === 'RECOVERY' ? 'Pulih · ' : 'Perlu diperiksa · ') + row.metric,
        <Health state={row.status} />,
      ])} empty="Belum ada peringatan yang memenuhi batas notifikasi." />
    </Panel>}
  </>
}
