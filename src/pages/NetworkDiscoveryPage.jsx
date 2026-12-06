import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { Badge, formatTime, Panel } from '../components/ui'
import { client } from '../data/monitoringContext'
import { errorMessages } from '../data/apiClient'

export function NetworkDiscoveryPage() {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')

  useEffect(() => {
    if (busy) return
    const controller = new AbortController()
    let timer
    async function poll() {
      try {
        const response = await client.networkDiscovery({ signal: controller.signal })
        if (!controller.signal.aborted) setData(response)
      } catch (failure) {
        if (!controller.signal.aborted) setError(errorMessages[failure.code] || 'Discovery belum dapat diakses.')
      } finally {
        if (!controller.signal.aborted) timer = setTimeout(poll, 5000)
      }
    }
    void poll()
    return () => { controller.abort(); clearTimeout(timer) }
  }, [busy])

  async function act(action, id) {
    setBusy(true)
    setError('')
    setMessage('')
    try {
      const result = await client.networkDiscovery({ action, id })
      setMessage(action === 'approve' ? 'Perangkat disetujui. Monitoring akan mengambil sampel pada siklus berikutnya.' :
        result.started ? 'Pemindaian dimulai.' : 'Pemindaian sedang berjalan atau jeda Rescan masih berlaku.')
    } catch (failure) {
      setError(errorMessages[failure.code] || 'Tindakan discovery gagal.')
    } finally {
      setBusy(false)
    }
  }

  return <Panel title="Network Discovery" subtitle={data?.subnets.join(', ') || 'Subnet backend belum tersedia'}
    action={<div className="d-flex gap-2 flex-wrap">
      <Link className="btn btn-outline-secondary btn-sm" to="/management">Device Monitoring</Link>
      <button className="btn btn-primary btn-sm" disabled={!data?.subnets.length || !data.can_manage || busy || data.running}
        onClick={() => act('rescan')}>{data?.running ? 'Memindai…' : 'Rescan'}</button>
    </div>}>
    {error && <p role="alert" className="alert alert-danger">{error}</p>}
    {message && <p role="status" className="alert alert-info">{message}</p>}
    {data?.error && <p role="alert" className="alert alert-warning">Konfigurasi subnet atau profil SNMP backend tidak valid.</p>}
    <p className="small text-muted">{data?.source === 'mikrotik' ? 'Sumber kandidat: tabel ARP MikroTik · ' : ''}Pemindaian otomatis setiap 15 menit · Mulai terakhir {formatTime(data?.last_scan)}</p>
    {data?.devices.length ? <div className="table-responsive"><table className="table align-middle">
      <thead><tr><th>Perangkat</th><th>Identitas SNMP</th><th>Terakhir terlihat</th><th>Status</th><th>Aksi</th></tr></thead>
      <tbody>{data.devices.map((device) => <tr key={device.id}>
        <th scope="row">{device.host}<small className="text-muted d-block">{device.mac || 'MAC tidak tersedia'}</small>
          <small className="text-muted d-block">{[device.model || device.vendor, device.type].filter(Boolean).join(' · ')}</small></th>
        <td>{device.hostname || 'Hostname belum tersedia'}<small className="d-block">{device.method?.toUpperCase()} {device.sys_descr}</small>
          <small className="d-block text-muted">{device.sys_object_id}</small></td>
        <td className="text-nowrap">{formatTime(device.last_seen)}</td>
        <td><Badge status={device.approved ? 'ready' : 'UNKNOWN'}>{device.approved ? 'Approved' : 'Pending'}</Badge></td>
        <td>{!device.approved && <button className="btn btn-sm btn-outline-primary" disabled={busy || !data.can_manage || !device.can_approve}
          title={device.can_approve ? undefined : 'Respons SNMP atau ICMP terbaru diperlukan'} onClick={() => act('approve', device.id)}>Approve</button>}</td>
      </tr>)}</tbody>
    </table></div> : <p className="mb-0">{data?.running ? 'Mencari perangkat pada subnet yang diizinkan…' : 'Belum ada perangkat yang ditemukan.'}</p>}
  </Panel>
}
