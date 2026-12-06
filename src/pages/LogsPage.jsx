import { useState } from 'react'
import { Link } from 'react-router'
import { Badge, CapabilityNotice, MetricCard, Panel, formatTime } from '../components/ui'
import { Modal } from '../components/Modal'
import { Evidence, JournalControls, JournalFeedback, JournalPagination } from '../components/JournalControls'
import { useJournal } from '../data/useJournal'

export function LogsPage({ scope = 'all' }) {
  const journal = useJournal('logs', { scope, category: 'monitoring' })
  const [selected, setSelected] = useState(null)
  const rows = journal.data?.items || []
  const unsupported = !['all', 'monitoring'].includes(journal.filters.category)
  const label = scope === 'network' ? 'Perangkat Jaringan' : scope === 'server' ? 'Server' : 'Monitoring'
  return <>
    <div className="row g-3 mb-4"><MetricCard label="Log sesuai filter" value={journal.data?.total ?? '—'} icon="journal-text" note="Total catatan backend, bukan jumlah baris halaman" /><MetricCard label="Jenis catatan" value="Event & pemeriksaan" icon="database" note="Hanya data monitoring yang benar-benar tersimpan" /><MetricCard label="Pembaruan daftar" value={journal.paused ? 'Dijeda' : '60 detik'} icon="clock-history" note="Tidak memulai pemeriksaan baru" /><MetricCard label="Cakupan aktif" value={label} icon="activity" note="Dikelompokkan berdasarkan perangkat terdaftar" /></div>
    <CapabilityNotice title="Data monitoring aktual">Kejadian dan hasil pemeriksaan rutin {label.toLowerCase()} dibaca dari penyimpanan NMS. Data tidak digandakan dan tidak dibuat oleh browser. Remote syslog belum dikumpulkan.</CapabilityNotice>
    <Panel title={`Log ${label}`} subtitle="Pencarian, waktu WIB, perangkat, tingkat keparahan, dan pembagian halaman diproses oleh NMS">
      <JournalControls journal={journal} kind="logs" scope={scope} />
      {unsupported && <div className="alert alert-info" role="status">Jurnal ini hanya memuat hasil dan event monitoring. Gunakan tab Aplikasi NMS atau Audit administratif untuk sumber tersebut; remote syslog belum dikumpulkan.</div>}
      <JournalFeedback journal={journal} emptyMessage="Tidak ada catatan pada filter dan rentang waktu ini." />
      {!!rows.length && <div className="table-responsive"><table className="table table-hover align-middle nms-table"><thead><tr><th>Waktu WIB</th><th>Jenis log</th><th>Perangkat</th><th>Tingkat keparahan</th><th>Pesan</th><th>Detail</th></tr></thead><tbody>{rows.map((r) => <tr key={r.id}><td className="text-nowrap">{formatTime(r.time)}</td><td><Badge>{r.scope === 'network' ? 'Jaringan' : r.scope === 'server' ? 'Server' : r.category}</Badge><small className="d-block text-muted">{r.recordType === 'check' ? 'Pemeriksaan rutin' : 'Kejadian monitoring'}</small></td><td className="nms-word-break"><strong>{r.device}</strong></td><td><Badge status={r.severity} />{r.recordType === 'check' && <small className="d-block text-muted">Hasil saat diperiksa</small>}</td><td className="nms-word-break">{r.message}</td><td><button className="btn btn-sm btn-outline-primary" aria-label={`Detail log ${r.id}`} onClick={() => setSelected(r)}>Detail</button></td></tr>)}</tbody></table></div>}
      <JournalPagination journal={journal} label="logs" />
    </Panel>
    {selected && <Modal title="Detail log monitoring" onClose={() => setSelected(null)} footer={<button className="btn btn-secondary" onClick={() => setSelected(null)}>Tutup</button>}><h3 className="h6">{selected.message}</h3><dl className="row"><dt className="col-sm-4">ID Catatan</dt><dd className="col-sm-8 nms-word-break">{selected.id}</dd><dt className="col-sm-4">Waktu</dt><dd className="col-sm-8">{formatTime(selected.time)}</dd><dt className="col-sm-4">Perangkat</dt><dd className="col-sm-8">{selected.device}</dd><dt className="col-sm-4">Jenis</dt><dd className="col-sm-8">{selected.recordType === 'check' ? 'Pemeriksaan rutin' : 'Kejadian monitoring'}</dd></dl><Evidence value={selected.evidence} />{selected.incidentId && <Link className="btn btn-outline-primary mt-3" to={`/alerts?incident=${encodeURIComponent(selected.incidentId)}`}>Buka insiden terkait</Link>}</Modal>}
  </>
}
