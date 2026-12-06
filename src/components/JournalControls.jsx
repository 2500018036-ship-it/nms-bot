import { Badge, formatTime } from './ui'
import { errorMessages } from '../data/apiClient'

const severityLabels = { CRITICAL: 'Kritis', WARNING: 'Perlu perhatian', INFO: 'Informasi', UNKNOWN: 'Belum diketahui' }
const evidenceLabels = {
  status:'Status yang dibaca', method:'Cara pemeriksaan', error:'Keterangan kegagalan', value:'Nilai terukur',
  threshold:'Batas peringatan', hysteresis:'Jarak pemulihan', state:'Kondisi komponen', health:'Kesehatan komponen',
  running:'Sedang berjalan', disabled:'Dinonaktifkan', restart_delta_15m:'Restart dalam 15 menit', name:'Nama',
  node:'Node', interface:'Antarmuka jaringan', source:'Asal data', previous:'Nilai sebelumnya', current:'Nilai terbaru',
  bits_per_second:'Kecepatan data', baseline_bps:'Kecepatan acuan', handshake_age_seconds:'Usia koneksi aman',
  scope:'Bagian yang diperiksa', certainty:'Batas kepastian', host:'Alamat perangkat', direction:'Arah',
  utilization_percent:'Pemakaian', capacity_bps:'Kapasitas sambungan', cpu_percent:'Pemakaian CPU',
  memory_percent:'Pemakaian memori', latency_ms:'Waktu respons', http_status:'Status layanan web',
  rx_percent:'Penerimaan data', tx_percent:'Pengiriman data', sustained_seconds:'Lama kondisi berlangsung',
  duplex:'Mode sambungan', rx_bps:'Data diterima', tx_bps:'Data dikirim', threshold_seconds:'Batas waktu',
  reason:'Alasan pemeriksaan', metric:'Bagian yang terpengaruh', unit:'Satuan', reading:'Pembacaan sensor',
}
const evidenceValues = { UP:'Berfungsi', DOWN:'Tidak merespons', DEGRADED:'Perlu diperiksa', UNKNOWN:'Belum diketahui',
  WARNING:'Perlu perhatian', CRITICAL:'Kritis', Normal:'Normal', Warning:'Perlu perhatian', Critical:'Kritis',
  active:'Aktif', inactive:'Tidak aktif', running:'Berjalan', stopped:'Berhenti', ok:'Normal', false:'Tidak', true:'Ya' }
function displayEvidence(key, value, all) {
  if (value === null) return 'Belum tersedia'
  if (typeof value === 'boolean') return value ? 'Ya' : 'Tidak'
  if (typeof value === 'number') {
    const number = String(Math.round(value * 10) / 10).replace('.', ',')
    if (['value','threshold','cpu_percent','memory_percent','utilization_percent','rx_percent','tx_percent'].includes(key)) {
      const unit = all.unit === 'error' ? 'kesalahan' : all.unit || (all.metric?.includes('%') || /cpu|memory|disk|storage/i.test(all.metric || '') ? '%' : '')
      return number + (unit ? ` ${unit}` : '')
    }
    return number
  }
  const known = evidenceValues[value]
  if (known) return known
  const errors = { timeout:'Waktu tunggu habis', icmp_no_reply:'Tidak ada balasan ICMP', snmp_request_failed:'Permintaan SNMP gagal',
    snmp_agent_error:'Agen SNMP menolak permintaan', authentication_failed:'Autentikasi ditolak', missing_credentials:'Kredensial belum tersedia',
    connection_failed:'Sambungan gagal' }
  if (key === 'error' && errors[value]) return errors[value]
  return value.replaceAll('_', ' ')
}

export function JournalControls({ journal, kind, scope = 'all' }) {
  const { filters: f, update, data, loading, refresh, paused, setPaused } = journal
  const devices = [...new Set([f.device, ...(data?.devices || [])])].filter(Boolean)
  return <div className="mb-4"><div className="row g-3">
    <div className="col-md-6 col-xl-4"><label className="form-label" htmlFor={`${kind}-search`}>Pencarian</label><input id={`${kind}-search`} className="form-control" placeholder="Pesan, perangkat, atau identitas kejadian…" value={f.q} maxLength={120} onChange={(e) => update({ q: e.target.value })} /></div>
    <div className="col-sm-6 col-xl-2"><label className="form-label" htmlFor={`${kind}-severity`}>Tingkat keparahan</label><select id={`${kind}-severity`} className="form-select" value={f.severity} onChange={(e) => update({ severity: e.target.value })}><option value="all">Semua tingkat</option>{['CRITICAL','WARNING','INFO','UNKNOWN'].map((s) => <option key={s} value={s}>{severityLabels[s]}</option>)}</select></div>
    <div className="col-sm-6 col-xl-3"><label className="form-label" htmlFor={`${kind}-device`}>Perangkat / layanan</label><select id={`${kind}-device`} className="form-select" value={f.device} onChange={(e) => update({ device: e.target.value })}><option value="">Semua perangkat / layanan</option>{devices.map((d) => <option key={d}>{d}</option>)}</select></div>
    <div className="col-sm-6 col-xl-3"><label className="form-label" htmlFor={`${kind}-period`}>Rentang waktu</label><select id={`${kind}-period`} className="form-select" value={f.period} onChange={(e) => update({ period: e.target.value })}>{kind === 'incidents' && <option value="all">Semua yang tersimpan</option>}<option value="24h">24 jam terakhir</option><option value="7d">7 hari terakhir</option><option value="30d">30 hari terakhir</option><option value="custom">Pilih waktu WIB</option></select></div>
    {f.period === 'custom' && <><div className="col-md-6"><label className="form-label" htmlFor={`${kind}-from`}>Mulai (WIB)</label><input id={`${kind}-from`} type="datetime-local" className="form-control" value={f.start} onChange={(e) => update({ start: e.target.value })} /></div><div className="col-md-6"><label className="form-label" htmlFor={`${kind}-until`}>Sampai (WIB)</label><input id={`${kind}-until`} type="datetime-local" className="form-control" value={f.end} onChange={(e) => update({ end: e.target.value })} /></div></>}
    {kind === 'logs' ? scope === 'all' ? <div className="col-md-6"><label className="form-label" htmlFor="logs-category">Kategori log</label><select id="logs-category" className="form-select" value={f.category} onChange={(e) => update({ category: e.target.value, source: 'all' })}><option value="all">Semua kategori tersedia</option><option value="monitoring">Monitoring</option><option value="application">Aplikasi · lihat tab Sistem NMS</option><option value="audit">Audit administratif · lihat tab Sistem NMS</option><option value="syslog">Syslog · belum diaktifkan</option></select></div> : <div className="col-md-6"><label className="form-label" htmlFor={`logs-scope-${scope}`}>Cakupan log</label><input id={`logs-scope-${scope}`} className="form-control" readOnly value={scope === 'network' ? 'Perangkat Jaringan' : 'Server'} /></div> : <div className="col-md-6"><label className="form-label" htmlFor="incidents-status">Status insiden</label><select id="incidents-status" className="form-select" value={f.status} onChange={(e) => update({ status: e.target.value })}><option value="ACTIVE">Aktif</option><option value="all">Aktif & historis</option><option value="RECOVERED">Pulih menurut monitoring</option><option value="RETIRED">Dihentikan oleh kebijakan/inventaris</option><option value="UNKNOWN">Bukti riwayat belum lengkap</option></select></div>}
  </div><div className="d-flex flex-wrap align-items-center gap-2 mt-3"><button className="btn btn-outline-primary" onClick={refresh} disabled={loading}>Perbarui daftar</button><button className="btn btn-outline-secondary" onClick={() => setPaused(!paused)}>{paused ? 'Lanjutkan pembaruan' : 'Jeda pembaruan'}</button><small className="text-muted ms-md-auto">{paused ? 'Pembaruan daftar dijeda' : f.page > 1 ? 'Halaman historis; pembaruan otomatis dijeda' : 'Membaca API setiap 60 detik'} · {data ? formatTime(data.generatedAt) : 'Menunggu respons API'}</small></div></div>
}
export function JournalFeedback({ journal, emptyMessage }) {
  if (journal.loading) return <p role="status" className="text-muted py-3"><span className="spinner-border spinner-border-sm me-2" />Membaca data backend…</p>
  if (journal.error) return <div role="alert" className="alert alert-warning">{errorMessages[journal.error] || 'Data belum dapat dibaca'}. Kegagalan API tidak berarti tidak ada log atau insiden.</div>
  if (!journal.data?.items.length) return <p className="text-muted py-4 text-center">{emptyMessage}</p>
  return null
}
export function JournalPagination({ journal, label }) {
  const { data, filters, update, setPage, loading } = journal
  const pages = data ? Math.max(1, Math.ceil(data.total / data.pageSize)) : 1
  return <div className="d-flex flex-wrap gap-3 align-items-center justify-content-between mt-4"><div className="small text-muted">{data ? `${data.total} hasil · halaman ${data.page} dari ${pages}` : 'Jumlah hasil belum tersedia'}</div><div className="d-flex align-items-center gap-2"><label className="small" htmlFor={`${label}-size`}>Baris</label><select id={`${label}-size`} className="form-select form-select-sm w-auto" value={filters.pageSize} onChange={(e) => update({ pageSize: Number(e.target.value) })}>{[10,25,50,100].map((n) => <option key={n}>{n}</option>)}</select><button className="btn btn-sm btn-outline-secondary" disabled={loading || !data || filters.page <= 1} onClick={() => setPage(filters.page - 1)}>Sebelumnya</button><button className="btn btn-sm btn-outline-secondary" disabled={loading || !data || filters.page >= pages} onClick={() => setPage(filters.page + 1)}>Berikutnya</button></div></div>
}
const incidentLabels = { ACTIVE: 'Aktif', RECOVERED: 'Pulih', RETIRED: 'Dihentikan oleh kebijakan', UNKNOWN: 'Riwayat belum lengkap' }
export function IncidentBadge({ status }) { return <Badge status={status === 'ACTIVE' ? 'WARNING' : status === 'RECOVERED' ? 'UP' : 'UNKNOWN'}>{incidentLabels[status] || status}</Badge> }
export function Evidence({ value }) {
  if (!Object.keys(value || {}).length) return <p className="text-muted small mb-0">Informasi pendukung tambahan tidak tersedia.</p>
  return <dl className="row small mb-0">{Object.entries(value).map(([key, v]) => <div className="col-12 mb-2" key={key}><dt>{evidenceLabels[key] || key.replaceAll('_', ' ')}</dt><dd className="nms-word-break mb-0">{displayEvidence(key, v, value)}</dd></div>)}</dl>
}
