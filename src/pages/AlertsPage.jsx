import { useState } from 'react'
import { usePlatform } from '../data/platformContext'
import { Feedback } from '../components/PlatformUI'
import { useSearchParams } from 'react-router'
import { Badge, CapabilityNotice, MetricCard, Panel, formatTime } from '../components/ui'
import { Confirmation, Modal } from '../components/Modal'
import { Evidence, IncidentBadge, JournalControls, JournalFeedback, JournalPagination } from '../components/JournalControls'
import { useIncident, useJournal } from '../data/useJournal'
import { errorMessages } from '../data/apiClient'

const deliveryLabels = {
  sent: 'Terkirim', pending: 'Menunggu pengiriman', failed: 'Gagal terkirim',
  suppressed: 'Tidak dikirim karena aturan pengulangan', uncertain: 'Hasil pengiriman belum pasti',
  not_queued: 'Belum ada catatan pengiriman',
}
const severityLabels = { CRITICAL: 'Kritis', WARNING: 'Perlu perhatian', INFO: 'Informasi', UNKNOWN: 'Belum diketahui' }
const timelineLabels = { ALERT: 'Gangguan terdeteksi', RECOVERY: 'Kondisi pulih', RETIRED: 'Pemeriksaan dihentikan', SUPPRESSED: 'Peringatan ditahan oleh aturan', CHANGE: 'Perubahan terpantau' }

function SeverityBadge({ severity }) {
  return <Badge status={severity}>{severityLabels[severity] || severityLabels.UNKNOWN}</Badge>
}

function IncidentDetail({ id, onClose, onDelete }) {
  const p = usePlatform()
  const [ack, setAck] = useState(null)
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const result = useIncident(id)
  const a = result.data
  return <Modal title="Rincian peringatan" onClose={onClose} footer={<>
    {a && p.canAcknowledge && <button type="button" className="btn btn-outline-danger me-auto" onClick={() => onDelete(a)}>Hapus catatan</button>}
    <button type="button" className="btn btn-secondary" onClick={onClose}>Tutup</button>
  </>}>
    {result.error ? <div className="alert alert-warning" role="alert">{errorMessages[result.error] || 'Rincian peringatan tidak dapat dibaca. Perbarui halaman dan coba lagi.'}</div> : !a ? <p role="status">Membaca rincian peringatan…</p> : <>
      <h3 className="h6">{a.title}</h3>
      {(a.parentName || a.component || a.location) && <p className="small text-muted">{[a.parentName, a.component, a.location].filter(Boolean).join(' · ')}</p>}
      {a.duration !== null && <p className="small">Lama kondisi tercatat: {Math.floor(a.duration / 60)} menit</p>}
      <div className="d-flex gap-2 mb-3"><SeverityBadge severity={a.severity} /><IncidentBadge status={a.status} /></div>

      <section className="alert alert-warning small" aria-label="Alasan dan dampak">
        <strong>Apa yang terdeteksi</strong>
        <p className="mb-2 mt-1">{a.cause || `NMS mendeteksi: ${a.title}. Nilai pemeriksaan rinci tidak tersedia pada catatan ini.`}</p>
        {a.impact && <><strong>Dampak yang mungkin</strong><p className="mb-2 mt-1">{a.impact}</p></>}
        {a.rootCause && <p className="mb-0 text-muted">{a.rootCause}</p>}
      </section>
      {a.recommendations?.length > 0 && <div className="alert alert-info small"><strong>Langkah pemeriksaan:</strong> {a.recommendations.join(' ')}</div>}

      <dl className="row small">
        <dt className="col-sm-4">Perangkat</dt><dd className="col-sm-8">{a.device}</dd>
        <dt className="col-sm-4">Mulai teramati</dt><dd className="col-sm-8">{formatTime(a.firstSeen)}</dd>
        <dt className="col-sm-4">Pembaruan terakhir</dt><dd className="col-sm-8">{formatTime(a.updatedAt)}</dd>
        <dt className="col-sm-4">Pemeriksaan terakhir</dt><dd className="col-sm-8">{formatTime(a.lastObservedAt)}</dd>
        <dt className="col-sm-4">Waktu pulih</dt><dd className="col-sm-8">{formatTime(a.resolvedAt)}</dd>
        <dt className="col-sm-4">Status Telegram</dt><dd className="col-sm-8">{deliveryLabels[a.delivery.status] || 'Status pengiriman belum dikenal'}<small className="d-block text-muted">Percobaan pengiriman: {a.delivery.attempts ?? 'Belum tersedia'}</small></dd>
      </dl>
      {a.status === 'RETIRED' && <div className="alert alert-info small">Pemeriksaan ini dihentikan karena aturan atau perubahan daftar perangkat. Ini tidak berarti perangkat sudah pulih.</div>}
      {a.partialHistory && <div className="alert alert-warning small">Sebagian riwayat awal sudah tidak tersedia. NMS tidak memperkirakan waktu atau status yang hilang.</div>}

      <div className="alert alert-secondary small">Catatan tindak lanjut hanya mencatat siapa yang memeriksa. Status pulih tetap ditentukan oleh monitoring.</div>
      {(ack || a.acknowledgment) ? <div className="alert alert-success small">Sudah ditindaklanjuti oleh {(ack || a.acknowledgment).actor} · {formatTime((ack || a.acknowledgment).at)}<div>{(ack || a.acknowledgment).note || 'Tidak ada catatan tambahan.'}</div></div> : a.acknowledgmentSupported && <form className="mb-3" onSubmit={async (event) => {
        event.preventDefault(); setBusy(true)
        try { const value = await p.mutate('acknowledge/' + id, { note }); setAck(value); result.refresh(); setError(null) }
        catch (failure) { setError(failure.code) }
        finally { setBusy(false) }
      }}>
        <label htmlFor="incident-note" className="form-label">Catatan tindak lanjut (opsional)</label>
        <input id="incident-note" className="form-control mb-2" maxLength={300} disabled={!p.canAcknowledge || busy} value={note} onChange={(event) => setNote(event.target.value)} />
        <button type="submit" className="btn btn-sm btn-primary" disabled={!p.canAcknowledge || busy}>{busy ? 'Menyimpan…' : 'Tandai sudah ditindaklanjuti'}</button>
        {!p.canAcknowledge && <small className="text-muted ms-2">Hanya Administrator yang dapat mencatat tindak lanjut.</small>}
      </form>}
      <Feedback error={error} />
      <h4 className="h6">Pembacaan saat kejadian</h4><Evidence value={a.evidence} />
      <h4 className="h6 mt-4">Urutan kejadian</h4>
      {!a.timeline.length ? <p className="text-muted small">Riwayat rinci tidak tersedia pada masa penyimpanan saat ini.</p> : <ol className="list-group list-group-numbered">{a.timeline.map((event) => <li className="list-group-item nms-word-break" key={event.id}>
        <strong>{timelineLabels[event.kind] || 'Perubahan status'}</strong> · {formatTime(event.time)}
        <div>{event.title}</div><small className="text-muted">Telegram: {deliveryLabels[event.delivery] || 'Status pengiriman belum diketahui'}</small>
        <details className="mt-2"><summary className="small">Pembacaan pendukung</summary><Evidence value={event.evidence} /></details>
      </li>)}</ol>}
      {a.timelineTruncated && <p className="text-muted small">Menampilkan paling banyak 100 kejadian terbaru.</p>}
      <details className="small mt-3"><summary>Kode referensi teknis</summary><code className="d-block nms-word-break mt-2">{a.id} · {a.key}</code></details>
    </>}
  </Modal>
}

export function AlertsPage() {
  const p = usePlatform()
  const journal = useJournal('incidents')
  const [params, setParams] = useSearchParams()
  const [deleting, setDeleting] = useState(null)
  const [deleteBusy, setDeleteBusy] = useState(false)
  const [deleteError, setDeleteError] = useState(null)
  const [notice, setNotice] = useState('')
  const id = params.get('incident')
  const rows = journal.data?.items || []
  const summary = journal.data?.summary

  async function deleteIncident() {
    if (!deleting) return
    setDeleteBusy(true); setDeleteError(null)
    try {
      await p.mutate(`incidents/${deleting.id}/delete`, { confirmation: true })
      setNotice(`Catatan peringatan dari ${deleting.device} dihapus dari daftar NMS.`)
      if (id === deleting.id) setParams({})
      setDeleting(null); journal.refresh()
    } catch (error) { setDeleteError(error.code || 'unavailable') }
    finally { setDeleteBusy(false) }
  }

  return <>
    <div className="row g-3 mb-4">
      <MetricCard label="Peringatan aktif" value={summary?.ACTIVE ?? '—'} icon="bell" note="Kondisi yang masih terdeteksi monitoring" />
      <MetricCard label="Sudah pulih" value={summary?.RECOVERED ?? '—'} icon="arrow-counterclockwise" note="Pemulihan tercatat dari pemeriksaan" />
      <MetricCard label="Pemeriksaan dihentikan" value={summary?.RETIRED ?? '—'} icon="archive" note="Aturan atau daftar perangkat berubah" />
      <MetricCard label="Tindak lanjut" value="Tersedia" icon="check2-circle" note="Administrator dapat menambahkan catatan" />
    </div>
    <Panel title="Peringatan dan Insiden" subtitle="Daftar ini menjelaskan kondisi yang terdeteksi dan mengikuti hasil pemeriksaan perangkat.">
      {notice && <div className="alert alert-success alert-dismissible" role="status">{notice}<button type="button" className="btn-close" aria-label="Tutup pesan" onClick={() => setNotice('')} /></div>}
      <JournalControls journal={journal} kind="incidents" />
      <JournalFeedback journal={journal} emptyMessage="Tidak ada peringatan pada pilihan filter ini. Jika API tidak dapat diakses, pesan kesalahan akan ditampilkan di sini." />
      {!!rows.length && <div className="table-responsive"><table className="table table-hover align-middle nms-table">
        <thead><tr><th>Tingkat</th><th>Kondisi dan perangkat</th><th>Status</th><th>Mulai (WIB)</th><th>Pembaruan terakhir</th><th>Tindak lanjut</th><th>Aksi</th></tr></thead>
        <tbody>{rows.map((alert) => <tr key={alert.id}>
          <td><SeverityBadge severity={alert.severity} /></td>
          <td className="nms-word-break"><strong>{alert.title}</strong><small className="d-block text-muted">{[alert.device, alert.parentName, alert.location].filter(Boolean).join(' · ')}</small>
            <details className="small mt-1"><summary>Pembacaan singkat</summary><div className="mt-2">{alert.cause || 'Nilai pemicu tidak disertakan pada catatan ini.'}{alert.impact && <p className="text-muted mt-1 mb-0">Dampak yang mungkin: {alert.impact}</p>}</div></details>
          </td>
          <td><IncidentBadge status={alert.status} /></td>
          <td className="text-nowrap">{formatTime(alert.firstSeen)}</td><td className="text-nowrap">{formatTime(alert.updatedAt)}</td>
          <td><Badge status={alert.acknowledgment ? 'UP' : 'UNKNOWN'}>{alert.acknowledgment ? 'Sudah dicatat' : 'Belum dicatat'}</Badge></td>
          <td className="text-nowrap"><button type="button" className="btn btn-sm btn-outline-primary" aria-label={`Rincian peringatan untuk ${alert.device}`} onClick={() => setParams({ incident: alert.id })}>Rincian</button>
            {p.canAcknowledge && <button type="button" className="btn btn-sm btn-outline-danger ms-2" onClick={() => { setDeleteError(null); setDeleting(alert) }}>Hapus</button>}
          </td>
        </tr>)}</tbody>
      </table></div>}
      <JournalPagination journal={journal} label="incidents" />
    </Panel>
    <CapabilityNotice title="Tentang status peringatan">NMS memperbarui status dari hasil monitoring. Menghapus catatan hanya menghilangkannya dari daftar ini. Data pemeriksaan, log monitoring, dan pesan Telegram tetap tersimpan.</CapabilityNotice>
    {id && <IncidentDetail id={id} onClose={() => setParams({})} onDelete={(alert) => { setParams({}); setDeleting(alert) }} />}
    {deleting && <Confirmation title="Hapus catatan peringatan?" danger busy={deleteBusy} onClose={() => setDeleting(null)} onConfirm={deleteIncident} confirmLabel="Hapus dari daftar">
      <p>Catatan dari <strong>{deleting.device}</strong> akan dihapus dari daftar Peringatan dan Insiden NMS.</p>
      <p className="small mb-0">Pemantauan tetap berjalan. Riwayat pemeriksaan, log monitoring, dan pesan Telegram tidak ikut dihapus. Jika kondisi aktif belum pulih, NMS tetap memantaunya tetapi catatan ini tidak akan muncul kembali.</p>
      {!p.canAcknowledge && <p className="small text-danger mt-2 mb-0">Hanya Administrator yang diizinkan menghapus catatan.</p>}
      <Feedback error={deleteError} />
    </Confirmation>}
  </>
}
