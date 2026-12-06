import { useEffect, useState } from 'react'
import { formatTime, MetricCard, Panel } from '../components/ui'
import { client } from '../data/monitoringContext'
import { errorMessages } from '../data/apiClient'

const speeds = [20, 30, 40, 50, 60, 70, 80, 90, 100]
const connection = { online: 'Terhubung', offline: 'Terputus', unknown: 'Belum terverifikasi' }
const modes = { auto: 'Automatic', manual: 'Manual', unknown: 'Belum terverifikasi' }
const levels = { ok: 'Normal', warning: 'Warning', critical: 'Critical', unknown: 'Belum terverifikasi' }
const tones = { ok: 'success', warning: 'warning', critical: 'danger', unknown: 'secondary' }
const messages = {
  auto_applied: 'IPMI berhasil mengaktifkan Automatic Mode.',
  emergency_auto: 'IPMI berhasil mengaktifkan Emergency Auto.',
  manual_applied: 'IPMI berhasil menerapkan kecepatan manual.',
  manual_failed_auto: 'Perintah manual gagal. IPMI berhasil kembali ke Automatic Mode.',
  startup_auto: 'IPMI mengaktifkan Automatic Mode saat pengendali dimulai.',
  service_stop_auto: 'IPMI mengaktifkan Automatic Mode saat pengendali dihentikan.',
  guard_auto: 'Proteksi host mengembalikan kipas ke Automatic Mode.',
  auto_failed: 'IPMI gagal mengaktifkan Automatic Mode. Periksa iDRAC dan kondisi kipas.',
  unsafe: 'Mode manual diblokir karena kesehatan sensor atau kesegaran sampel belum memenuhi kebijakan.',
  speed_blocked: 'Persentase berada di bawah batas yang ditetapkan pada Proxmox.',
  control_unavailable: 'Hasil perintah belum terverifikasi. Periksa status terbaru dan log Proxmox.',
  asset_mismatch: 'Identitas server pada pengendali tidak cocok.',
  busy: 'Pengendali sedang memproses perubahan. Coba kembali.',
  not_configured: 'Pengendali belum dikonfigurasi.',
}

function SensorTable({ title, rows }) {
  return <Panel title={title}>
    {rows.length === 0 ? <p className="text-muted mb-0">Belum ada pembacaan sensor.</p> :
      <div className="table-responsive"><table className="table align-middle mb-0">
        <thead><tr><th scope="col">Sensor</th><th scope="col">Pembacaan</th><th scope="col">Status</th></tr></thead>
        <tbody>{rows.map((sensor) => <tr key={sensor.id}>
          <th scope="row">{sensor.name}</th>
          <td>{sensor.value ?? sensor.reading ?? '—'} {sensor.value !== null && (sensor.kind === 'temperature' ? '°C' : sensor.unit)}</td>
          <td><span className={`badge text-bg-${tones[sensor.severity] || 'secondary'}`}>{levels[sensor.severity] || '—'}</span>
            <small className="text-muted ms-2">{sensor.status}</small></td>
        </tr>)}</tbody>
      </table></div>}
  </Panel>
}

export function FanControlPage() {
  const [status, setStatus] = useState(null)
  const [error, setError] = useState('')
  const [draftSpeed, setDraftSpeed] = useState(null)
  const [editManual, setEditManual] = useState(null)
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState(null)
  const [refreshAfter, setRefreshAfter] = useState(null)
  const sampleAt = status?.snmp?.sample?.at
  const speed = draftSpeed ?? status?.ipmi?.speed ?? status?.snmp?.sample?.policy?.min_speed ?? 40
  const waitingForSample = refreshAfter !== null && !(sampleAt > refreshAfter)

  useEffect(() => {
    if (busy) return
    const controller = new AbortController()
    let timer
    async function poll() {
      try {
        const data = await client.fanControl({ signal: controller.signal })
        if (!controller.signal.aborted) {
          setStatus(data)
          setError('')
        }
      } catch (failure) {
        if (!controller.signal.aborted) {
          setStatus(null)
          setError(errorMessages[failure.code] || 'Status pengendali belum tersedia.')
        }
      } finally {
        if (!controller.signal.aborted) timer = setTimeout(poll, waitingForSample ? 2500 : 8000)
      }
    }
    void poll()
    return () => {
      controller.abort()
      clearTimeout(timer)
    }
  }, [busy, waitingForSample])

  async function apply(action) {
    setBusy(true)
    setConfirm(false)
    setResult(null)
    try {
      const body = action === 'manual' ? { action, speed, confirmed: true } : { action }
      const response = await client.fanControl({ body })
      const success = ['manual_applied', 'auto_applied', 'emergency_auto'].includes(response.result)
      setResult({ message: messages[response.result] || 'Perintah ditolak.', success })
      if (success && response.at) {
        setRefreshAfter(response.at)
        setEditManual(null)
        setDraftSpeed(null)
      }
      if (response.mode) setStatus((previous) => previous && ({ ...previous, ipmi: { ...previous.ipmi, ...response } }))
    } catch (failure) {
      setResult({ message: errorMessages[failure.code] || 'Hasil perintah belum terverifikasi.', success: false })
    } finally {
      setBusy(false)
    }
  }

  if (error) return <div className="alert alert-warning" role="alert">{error}</div>
  if (!status) return <p aria-live="polite">Memeriksa pengendali kipas…</p>
  if (!status.configured) return <div className="alert alert-info">Server Fan Control belum dikonfigurasi pada backend NMS.</div>

  const { sample } = status.snmp
  const ipmi = status.ipmi
  const rows = sample?.sensors || []
  const minimum = sample?.policy.min_speed
  const manualSelected = editManual ?? ipmi.mode === 'manual'
  const allowManual = status.can_control && sample?.health === 'ok' && ipmi.connection === 'online' && speed >= minimum

  return <>
    <Panel title={sample?.hostname || 'Dell PowerEdge R710'}
      subtitle={sample ? `${sample.model} · ${sample.asset_id} · sampel ${formatTime(sample.at)}` : 'Identitas host menunggu sampel SNMP'}>
      <div className="row g-3">
        <MetricCard label="SNMP" columnClass="col-md-4" value={connection[status.snmp.connection] || connection.unknown} icon="activity"
          note={sample ? 'SNMPv3 · Net-SNMP Extend' : 'Sampel sensor terbaru belum tersedia'} />
        <MetricCard label="IPMI" columnClass="col-md-4" value={connection[ipmi.connection] || connection.unknown} icon="hdd-stack" note="BMC/iDRAC melalui host Proxmox" />
        <MetricCard label="Kesehatan hardware" columnClass="col-md-4" value={levels[sample?.health] || levels.unknown} icon="heart-pulse"
          note={sample ? `Warning ${sample.policy.warning_c} °C · Critical ${sample.policy.critical_c} °C` : 'Menunggu data SNMP'} />
      </div>
    </Panel>
    {['warning', 'critical'].includes(sample?.health) &&
      <div className={`alert alert-${tones[sample.health]}`} role="alert">
        {levels[sample.health]} terdeteksi. Mode manual diblokir. Periksa tabel sensor dan status Automatic Mode.
      </div>}
    <Panel title="Pengaturan kipas">
      <div className="d-flex flex-wrap gap-2 align-items-center mb-3" aria-live="polite">
        <span className="text-muted">Mode aktif</span>
        <strong>{modes[ipmi.mode] || modes.unknown}</strong>
        {ipmi.speed != null && <span className="badge text-bg-primary">Target diterapkan {ipmi.speed}%</span>}
        {ipmi.at && <small className="text-muted ms-md-2">{formatTime(ipmi.at)} · {messages[ipmi.result]}</small>}
      </div>
      {status.can_control ? <>
        <div className="d-flex flex-wrap align-items-center justify-content-between gap-3">
          <div className="d-flex flex-wrap gap-2" role="group" aria-label="Mode kipas">
            <button type="button" className={`btn ${!manualSelected && ipmi.mode === 'auto' ? 'btn-primary' : 'btn-outline-primary'}`}
              aria-pressed={!manualSelected && ipmi.mode === 'auto'} disabled={busy}
              onClick={() => { setEditManual(false); void apply('auto') }}>Automatic Mode</button>
            <button type="button" className={`btn ${manualSelected ? 'btn-primary' : 'btn-outline-primary'}`}
              aria-pressed={manualSelected} disabled={busy}
              onClick={() => setEditManual(true)}>Manual Mode</button>
          </div>
          <button type="button" className="btn btn-outline-danger" disabled={busy} onClick={() => apply('emergency')}>Emergency Auto</button>
        </div>
        {manualSelected && <fieldset className="border rounded p-3 mt-3" disabled={busy}>
          <legend className="float-none w-auto px-2 fs-6 fw-semibold mb-0">Target kecepatan</legend>
          <div className="d-flex flex-wrap gap-2">
            {speeds.map((value) => <div key={value}>
              <input className="btn-check" type="radio" name="fan-speed" id={`fan-speed-${value}`}
                checked={speed === value} disabled={minimum != null && value < minimum}
                onChange={() => { setDraftSpeed(value); setConfirm(false) }} />
              <label className="btn btn-outline-primary" htmlFor={`fan-speed-${value}`}>{value}%</label>
            </div>)}
          </div>
          <div className="d-flex flex-wrap justify-content-between align-items-center gap-2 mt-3">
            <div>
              <strong>Dipilih {speed}%</strong>
              {minimum != null && <small className="text-muted ms-2">Minimum host {minimum}%</small>}
            </div>
            <button type="button" className="btn btn-primary" disabled={!allowManual || confirm} onClick={() => setConfirm(true)}>Apply</button>
          </div>
          {!allowManual && <p className="small text-muted mt-2 mb-0">Apply tersedia saat IPMI terhubung, sampel sensor aman, dan target memenuhi batas minimum.</p>}
        </fieldset>}
      </> : <p className="text-muted mb-0">Login dengan akun administrator server untuk mengatur kipas.</p>}
      {confirm && <div className="alert alert-warning mt-3 mb-0">
        <p>Aktifkan Manual Mode dan terapkan kecepatan {speed}% pada {sample?.hostname || 'server'}?</p>
        <button type="button" className="btn btn-primary me-2" disabled={!allowManual || busy} onClick={() => apply('manual')}>Konfirmasi {speed}%</button>
        <button type="button" className="btn btn-outline-secondary" onClick={() => setConfirm(false)}>Batal</button>
      </div>}
      {busy && <p className="mt-3 mb-0" role="status">Menunggu hasil perintah IPMI…</p>}
      {result && <div className={`alert alert-${result.success ? 'success' : 'warning'} mt-3 mb-0`} role="status">{result.message}</div>}
      {waitingForSample && <p className="text-muted mt-2 mb-0" role="status">Menunggu pembacaan RPM SNMP setelah perubahan…</p>}
    </Panel>
    <div className="row g-3">
      <div className="col-12 col-xl-6"><SensorTable title="RPM aktual kipas · SNMP" rows={rows.filter((row) => row.kind === 'fan')} /></div>
      <div className="col-12 col-xl-6"><SensorTable title="Temperatur" rows={rows.filter((row) => row.kind === 'temperature')} /></div>
    </div>
    <SensorTable title="Sensor hardware lainnya" rows={rows.filter((row) => row.kind === 'hardware')} />
  </>
}
