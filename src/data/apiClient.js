import { historyTargets } from './capabilities.js'

export class ApiError extends Error {
  constructor(code) { super(code); this.name = 'ApiError'; this.code = code }
}
export function createApiClient(config, fetcher = globalThis.fetch, timeoutMs = 8000) {
  async function request(path, signal, body) {
    if (!config.enabled) throw new ApiError(config.invalid ? 'invalid_config' : 'not_configured')
    const controller = new AbortController()
    let timedOut = false
    const abort = () => controller.abort()
    if (signal?.aborted) abort()
    signal?.addEventListener('abort', abort, { once: true })
    const requestTimeout = /^\/api\/platform\/inventory\/inv_[a-f0-9]{24}\/test$/.test(path) ? Math.max(timeoutMs, 45000) : timeoutMs
    const extendedTimeout = path === '/api/platform/fan-control'
      ? Math.max(requestTimeout, body === undefined ? 14000 : 32000)
      : /\/api\/platform\/(?:portal\/test|telegram\/test)$/.test(path) ? Math.max(requestTimeout, 15000) : requestTimeout
    const timer = setTimeout(() => { timedOut = true; controller.abort() }, extendedTimeout)
    try {
      const response = await fetcher(`${config.base}${path}`, {
        method: body === undefined ? 'GET' : 'POST', credentials: 'same-origin', signal: controller.signal,
        headers: { Accept: 'application/json', ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }), cache: 'no-store', redirect: 'error',
      })
      if (response.status === 401) {
        if (!path.startsWith('/api/auth/') && typeof window !== 'undefined') window.dispatchEvent(new Event('nms:auth-expired'))
        throw new ApiError(path === '/api/auth/login' ? 'invalid_credentials' : 'auth_required')
      }
      if (response.status === 403) throw new ApiError('permission_denied')
      const validation = response.status === 400
      if (response.status === 409) throw new ApiError('revision_conflict')
      if (response.status === 429) throw new ApiError('rate_limited')
      if (response.status === 404) throw new ApiError('not_found')
      if (!response.ok && !validation) throw new ApiError('unavailable')
      if (!response.headers.get('content-type')?.includes('application/json')) throw new ApiError('invalid_response')
      const maxBytes = 2 * 1024 * 1024
      if (Number(response.headers.get('content-length')) > maxBytes) throw new ApiError('response_too_large')
      const reader = response.body?.getReader()
      if (!reader) throw new ApiError('invalid_response')
      const chunks = []; let length = 0
      try {
        while (true) {
          const { done, value } = await reader.read()
          if (done) break
          length += value.byteLength
          if (length > maxBytes) { await reader.cancel(); throw new ApiError('response_too_large') }
          chunks.push(value)
        }
      } finally { reader.releaseLock() }
      const bytes = new Uint8Array(length); let offset = 0
      for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength }
      let parsed
      try { parsed = JSON.parse(new TextDecoder().decode(bytes)) }
      catch { throw new ApiError(validation ? 'validation_failed' : 'invalid_response') }
      if (validation) throw new ApiError(Object.hasOwn(errorMessages, parsed.code) ? parsed.code : 'validation_failed')
      return parsed
    } catch (error) {
      if (error instanceof ApiError) throw error
      throw new ApiError(timedOut ? 'timeout' : controller.signal.aborted ? 'cancelled' : 'unavailable')
    } finally {
      clearTimeout(timer); signal?.removeEventListener('abort', abort)
    }
  }
  const get = (path, signal) => request(path, signal)
  return {
    serverMonitoring: (signal) => get('/api/platform/server-monitoring', signal),
    networkDiscovery: ({ action, id, signal } = {}) => {
      const base = '/api/platform/network-discovery'
      if (action === 'rescan') return request(base + '/rescan', signal, {})
      if (action === 'approve' && /^[a-f0-9]{24}$/.test(id || '')) return request(base + '/' + id + '/approve', signal, {})
      if (action) return Promise.reject(new ApiError('target_not_allowed'))
      return get(base, signal)
    },
    fanControl: ({ body, signal } = {}) => request('/api/platform/fan-control', signal, body),
    platform: (path = '', { body, params = {}, signal } = {}) => {
      const valid = /^(?:|access|portal\/test|telegram(?:\/bindings|\/test)?|server-hierarchy|reset-plan|optional-api-approval|settings|export|restore|users(?:\/delete)?|audit|report|application-logs|assistant-history|ask|topology-verify|monitoring\/(?:enrollment|routeros\/read)|inventory\/import|device-backups(?:\/inv_[a-f0-9]{24}\/(?:run|policy)|\/backup_[a-f0-9]{24}(?:\/restore)?|\/runs\/run_[a-f0-9]{24}|\/compare)?|(?:integrations|topologies|inventory|maintenance)(?:\/[a-z0-9_]{1,80}(?:\/(?:delete|test))?)?|jobs\/job_[a-f0-9]{24}|acknowledge\/inc_(?:event_[1-9]\d{0,14}|state_[a-f0-9]{20})|incidents\/inc_(?:event_[1-9]\d{0,14}|state_[a-f0-9]{20})\/delete)$/.test(path)
      const allowed = path === 'report' ? ['target','from','to','resource'] : path === 'audit' ? ['page','q'] : path === 'application-logs' ? ['page','q','level','from','to'] : path === 'assistant-history' ? ['before'] : path === 'device-backups/compare' ? ['left','right'] : []
      if (!valid || Object.keys(params).some((key) => !allowed.includes(key))) return Promise.reject(new ApiError('target_not_allowed'))
      const query = new URLSearchParams(params)
      return request(`/api/platform${path ? '/' + path : ''}${query.size ? '?' + query : ''}`, signal, body)
    },
    status: (signal) => get('/api/status', signal), events: (signal) => get('/api/events', signal),
    session: (signal) => get('/api/auth/session', signal),
    login: ({ username, password, remember = false }, signal) => request('/api/auth/login', signal, { username, password, remember }),
    logout: (signal) => request('/api/auth/logout', signal, {}),
    credentials: (targetType, id, { credentials, signal } = {}) => {
      const validType = ['integration', 'inventory', 'device'].includes(targetType)
      const validId = targetType === 'integration' ? /^(?:int_[a-f0-9]{24}|svc_[a-f0-9]{20})$/.test(id || '')
        : targetType === 'inventory' ? /^inv_[a-f0-9]{24}$/.test(id || '')
          : targetType === 'device' ? /^device_[a-f0-9]{12}$/.test(id || '') : false
      if (!validType || !validId) return Promise.reject(new ApiError('target_not_allowed'))
      return request(`/api/platform/credentials/${targetType}/${id}`, signal, credentials === undefined ? undefined : { credentials })
    },
    devices: (signal) => get('/api/devices', signal),
    health: (signal) => get('/api/health', signal),
    services: (signal) => get('/api/services', signal),
    journal: (kind, params, signal) => {
      if (!['logs', 'incidents'].includes(kind)) return Promise.reject(new ApiError('target_not_allowed'))
      const allowed = new Set(['page','page_size','q','severity','device','from','to', ...(kind === 'logs' ? ['category','source','scope'] : ['status'])])
      if (Object.keys(params).some((k) => !allowed.has(k))) return Promise.reject(new ApiError('invalid_filter'))
      const query = new URLSearchParams(Object.entries(params).filter(([, value]) => value !== '' && value !== undefined))
      return get(`/api/${kind}?${query}`, signal)
    },
    incident: (id, signal) => typeof id === 'string' && /^inc_(event_[1-9]\d{0,14}|state_[a-f0-9]{20})$/.test(id) ? get(`/api/incidents/${id}`, signal) : Promise.reject(new ApiError('target_not_allowed')),
    device: (id, signal) => /^[a-z0-9_]{1,80}$/.test(id) ? get(`/api/devices/${id}`, signal) : Promise.reject(new ApiError('target_not_allowed')),
    history: (target, signal) => {
      if (!historyTargets.includes(target) && !/^inventory_inv_[a-f0-9]{24}$/.test(target) && !/^service_(?:int_[a-f0-9]{24}|svc_[a-f0-9]{20})$/.test(target)) return Promise.reject(new ApiError('target_not_allowed'))
      return get(`/api/history?target=${encodeURIComponent(target)}`, signal)
    },
  }
}
export const errorMessages = {
  topology_unverified: 'Topologi belum tersimpan. Hubungkan semua node dengan bukti koneksi terbaru.',
  discovery_snmp_required: 'Perangkat harus merespons SNMP atau ICMP pada pemindaian terbaru sebelum disetujui.',
  optional_api_approval_required:'Integrasi API baru memerlukan persetujuan khusus; pilih protokol standar terlebih dahulu.',
  invalid_parent:'Pilih server fisik induk yang masih tersedia.',parent_required:'Komponen harus ditautkan ke server fisik.',parent_has_components:'Pindahkan komponen ke induk lain sebelum menghapus server.',
  user_confirmation_required:'Konfirmasikan perubahan hak akses atau penghapusan pengguna.',invalid_bot_token:'Format token bot Telegram tidak valid.',account_unavailable:'Akun NMS tidak tersedia atau nonaktif.',telegram_not_configured:'Token bot belum dikonfigurasi.',
  not_configured: 'API belum dihubungkan', invalid_config: 'Konfigurasi API tidak valid',
  auth_required: 'Autentikasi gateway diperlukan', rate_limited: 'API membatasi permintaan',
  unavailable: 'API belum dapat dijangkau', timeout: 'Waktu tunggu API habis',
  invalid_response: 'Format respons API belum sesuai', response_too_large: 'Respons API melewati batas aman',
  invalid_credentials: 'Username atau password tidak sesuai.',
  target_not_allowed: 'Target atau jalur permintaan tidak diizinkan.', cancelled: 'Permintaan dibatalkan',
  invalid_filter: 'Filter waktu tidak valid. Gunakan waktu WIB, urutan awal–akhir yang benar, dan rentang log maksimum 31 hari.',
  ai_unavailable: 'Provider AI belum dapat menyelesaikan jawaban. Monitoring dan notifikasi tetap berjalan.',
  permission_denied: 'Role akun ini tidak mengizinkan tindakan tersebut.',
  incident_confirmation_required: 'Penghapusan insiden belum dikonfirmasi. Muat ulang halaman lalu ulangi tindakan.',
  credential_vault_unavailable: 'Vault kredensial belum siap atau kunci server tidak valid. Kredensial tidak dibaca atau disimpan.',
  backup_unsupported: 'Backup belum tersedia untuk perangkat ini. Ekspor baca-saja belum disiapkan.',
  backup_busy: 'Backup perangkat ini sedang berjalan. Tunggu hingga pekerjaan selesai.',
  backup_unavailable: 'File backup tidak dapat dibuka atau kunci enkripsinya tidak tersedia.',
  backup_integrity_failed: 'Checksum backup tidak cocok. File tidak diberikan untuk diunduh atau dipulihkan.',
  backup_device_mismatch: 'Versi yang dipilih berasal dari perangkat berbeda.',
  restore_confirmation_required: 'Konfirmasi pemulihan tidak cocok. File tidak diunduh.',
  host_not_allowed: 'Alamat ini belum diizinkan untuk monitoring. Centang izin alamat saat mendaftarkan perangkat atau minta Administrator menambahkannya.',
  invalid_mac_address: 'MAC harus berformat AA:BB:CC:DD:EE:FF.',
  invalid_dhcp_tracking: 'Pelacakan DHCP memerlukan MAC perangkat dan metode ICMP.',
  referenced_by_topology: 'Perangkat masih digunakan oleh topologi. Izinkan pelepasan tautan ketika menghapus.',
  monitor_limit: 'Batas perangkat monitoring aktif tercapai. Nonaktifkan perangkat yang tidak digunakan.',
  missing_snmp_credentials: 'Kredensial SNMP belum diisi di vault perangkat.',
  missing_ssh_credentials: 'Kredensial SSH dan host key Linux belum diisi di vault perangkat.',
  ssh_host_key_mismatch: 'Host key SSH server berubah atau tidak cocok. Polling dihentikan demi mencegah koneksi ke host palsu.',
  ssh_host_key_invalid: 'Format host key SSH tidak valid. Tempel algoritma dan key Base64 yang telah diverifikasi.',
  ssh_unsupported_os: 'SSH monitoring saat ini hanya mendukung Linux. Gunakan SNMP atau ICMP untuk Windows.',
  ssh_command_failed: 'Perangkat menolak perintah monitoring baca-saja atau akun tidak memiliki izin membaca metrik OS.',
  ssh_connection_failed: 'Koneksi SSH gagal. Periksa TCP 22, alamat, host key, dan akses jaringan.',
  unsupported_auth_protocol: 'Versi pustaka SNMP poller tidak mendukung auth protocol perangkat.',
  snmp_agent_error: 'Perangkat menolak permintaan SNMP. Periksa view dan izin baca-saja.',
  snmp_identity_unavailable: 'Agen merespons tetapi OID system identity tidak tersedia.',
  snmp_request_failed: 'Permintaan SNMP gagal. Periksa UDP 161 dan pengaturan autentikasi.',
  adapter_unavailable: 'Adapter SNMP belum tersedia pada server.',
  unsupported_monitor_category: 'Kategori tidak tersedia pada data terbaru perangkat ini. Jalankan uji koneksi lagi.',
  invalid_monitor_categories: 'Pilihan kategori monitoring tidak valid.',
  credential_host_mismatch: 'Referensi credential tidak cocok dengan alamat perangkat yang dikonfigurasi di server.',
  duplicate_host: 'Alamat sudah terdaftar. Edit perangkat yang ada.',
  invalid_number: 'Nilai interval atau port berada di luar batas yang diizinkan.',
  invalid_host: 'Alamat perangkat tidak valid. Gunakan alamat IP atau hostname tanpa URL dan port.',
  validation_failed: 'Konfigurasi ditolak server. Periksa field wajib, host yang diizinkan, format, dan batas nilai.',
  revision_conflict: 'Data sudah berubah di server atau alamat duplikat. Muat ulang sebelum menyimpan kembali.',
  not_found: 'Data atau endpoint tidak ditemukan',
}
