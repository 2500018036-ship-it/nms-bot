import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router'
import { usePlatform } from '../data/platformContext'
import { Badge, Panel, formatTime } from './ui'
import { monitorCategories } from '../devices/model'
import { inventoryValue } from '../devices/serverInventory'
import { errorMessages } from '../data/apiClient'
import {DevicePolledDetails} from './DevicePolledDetails'
import {ageDeviceSummary} from '../devices/deviceSummary'
import { physicalInfrastructureDevices } from '../data/physicalInfrastructure'

const deviceGroups=[['all','Semua perangkat fisik'],['router','Router'],['switch','Switch'],['firewall','Firewall'],['access-point','Access point'],['servers','Server fisik']]
const inGroup=(d,group)=>group==='all'||group==='servers'&&['server','hypervisor','container-host'].includes(d.type)||d.type===group
const statusText={CONNECTED:'Terhubung',PARTIAL:'Sebagian pemeriksaan merespons',UNREACHABLE:'Tidak merespons',WAITING_FOR_SAMPLE:'Menunggu polling pertama',STALE:'Sampel kedaluwarsa',DISABLED:'Monitoring dinonaktifkan',NOT_CONFIGURED:'Metode belum dikonfigurasi',COLLECTION_FAILED:'Pengumpulan data gagal',UNKNOWN:'Belum diketahui'}
const display=(value)=>value===null||value===undefined||value===''?'—':typeof value==='number'?Number.isInteger(value)?value.toLocaleString('id-ID'):value.toLocaleString('id-ID',{maximumFractionDigits:2}):String(value)

export function DeviceMonitoringOverview(){
  const p=usePlatform();const [group,setGroup]=useState(()=>{const stored=sessionStorage.getItem('nms-overview-group');return deviceGroups.some(([id])=>id===stored)?stored:'all'});const [states,setStates]=useState([]);const [selectedId,setSelectedId]=useState('');const [loading,setLoading]=useState(false);const [error,setError]=useState('');const [busy,setBusy]=useState('');const [intervalDrafts,setIntervalDrafts]=useState({})
  const refresh=useCallback(async()=>{setLoading(true);try{const value=await p.client.platform('monitoring/enrollment');setStates(value.inventory||[]);setError('')}catch(e){setError(e.code||'unavailable')}finally{setLoading(false)}},[p.client])
  useEffect(()=>{const start=setTimeout(refresh,0);const timer=setInterval(refresh,30000);return()=>{clearTimeout(start);clearInterval(timer)}},[refresh])
  const choices=physicalInfrastructureDevices(p.inventory).filter((d)=>inGroup(d,group));const device=choices.find((d)=>d.id===selectedId)||choices[0];const activeId=device?.id||'';const state=ageDeviceSummary(states.find((d)=>d.id===activeId),p.now);const categories=monitorCategories.filter(([id])=>state?.supported_categories?.includes(id));const intervalDraft=intervalDrafts[activeId]??device?.interval??''
  const save=async(patchValue)=>{if(!device||busy)return;setBusy('save');setError('');try{await p.mutate(`inventory/${device.id}`,{revision:device.revision,value:{...inventoryValue(device),...patchValue}});if(patchValue.interval!==undefined)setIntervalDrafts((old)=>{const next={...old};delete next[device.id];return next});await refresh()}catch(e){setError(e.code||'unavailable')}finally{setBusy('')}}
  const runTest=async()=>{if(!device||busy)return;setBusy('test');setError('');try{const result=await p.client.platform(`inventory/${device.id}/test`,{body:{}});if(result.error)setError(result.error);await refresh()}catch(e){setError(e.code||'unavailable')}finally{setBusy('')}}
  const toggle=(id,checked)=>{const current=new Set(state?.enabled_categories||[]);checked?current.add(id):current.delete(id);return save({monitor_categories:categories.map(([key])=>key).filter((key)=>current.has(key))})}
  const telemetry=state?.telemetry||{};const allowed=new Set(state?.enabled_categories||[]);const canManage=p.capabilities.permissions?.includes('inventory.manage');const errorText=(value)=>errorMessages[value]||value
  const kv=[]
  if(allowed.has('network_status'))kv.push(['Status jaringan',statusText[state?.integration_state]||state?.health?.status||'Belum diketahui'])
  if(allowed.has('latency'))kv.push(['Latensi',telemetry.latency_ms===null||telemetry.latency_ms===undefined?'—':`${display(telemetry.latency_ms)} ms`])
  if(allowed.has('cpu'))kv.push(['CPU',telemetry.cpu_percent===null||telemetry.cpu_percent===undefined?'—':`${display(telemetry.cpu_percent)}%`])
  if(allowed.has('memory'))kv.push(['Memori',telemetry.memory_percent===null||telemetry.memory_percent===undefined?'—':`${display(telemetry.memory_percent)}%`])
  if(allowed.has('system_information'))kv.push(['Sistem',telemetry.system_info?.description||telemetry.system_info?.version||telemetry.system_info?.['board-name']||telemetry.version?.version||telemetry.method])
  if(allowed.has('virtualization'))kv.push(['Node / VM / storage',`${telemetry.nodes?.length||0} / ${telemetry.guests?.length||0} / ${telemetry.storage?.length||0}`])
  if(allowed.has('storage'))kv.push(['Penyimpanan',`${telemetry.disks?.length||0} disk · ${telemetry.storage?.length||0} storage`])
  return <Panel title="Monitoring per perangkat" subtitle="Status, data terdeteksi, dan pilihan polling khusus perangkat" action={<div className="d-flex gap-2"><Link className="btn btn-sm btn-outline-primary" to="/management">Kelola perangkat</Link><button className="btn btn-sm btn-outline-secondary" disabled={loading||busy!==''} onClick={refresh}>Perbarui</button></div>}>
    {!p.inventory.length?<div className="alert alert-info mb-0">Belum ada perangkat terdaftar. <Link to="/management">Buka wizard integrasi</Link> untuk menambahkan perangkat.</div>:<>
      <div className="row g-3 align-items-end mb-3"><div className="col-md-3"><label className="form-label" htmlFor="overview-category">Kategori perangkat</label><select id="overview-category" className="form-select" value={group} onChange={(e)=>{setGroup(e.target.value);sessionStorage.setItem('nms-overview-group',e.target.value)}}>{deviceGroups.map(([id,label])=><option value={id} key={id}>{label}</option>)}</select></div><div className="col-md-4"><label className="form-label" htmlFor="overview-device-select">Pilih perangkat terintegrasi</label><select id="overview-device-select" className="form-select" value={activeId} onChange={(e)=>setSelectedId(e.target.value)}>{!choices.length&&<option value="">Belum ada perangkat dalam kategori ini</option>}{choices.map((d)=><option key={d.id} value={d.id}>{d.name} · {d.host}{d.vendor?` · ${d.vendor}`:''}</option>)}</select></div><div className="col-md-3"><label className="form-label" htmlFor="overview-poll-interval">Interval polling (detik)</label><input id="overview-poll-interval" type="number" min="15" max="86400" className="form-control" value={intervalDraft} disabled={!canManage||!device} onChange={(e)=>setIntervalDrafts((old)=>({...old,[activeId]:e.target.value}))} onBlur={()=>{const value=Number(intervalDraft);if(device&&Number.isInteger(value)&&value>=15&&value<=86400&&value!==device.interval)save({interval:value})}}/></div><div className="col-md-2"><button className="btn btn-outline-primary w-100" disabled={!device||!state?.monitor_target||busy!==''} onClick={runTest}>{busy==='test'?'Menguji…':'Uji koneksi'}</button></div></div>
      {state?.reachability?.reachability_status==='UP'&&state?.health?.error&&<div className="alert alert-info">Perangkat terjangkau melalui ICMP. Pengambilan data {device?.monitor_method?.toUpperCase()} belum berhasil. Periksa layanan protokol, kredensial yang harus persis sama, dan izin sumber poller 192.168.20.194; status ini bukan berarti perangkat offline.</div>}
      {error&&<div className="alert alert-warning py-2" role="status">{errorText(error)}</div>}
      <div className="d-flex flex-wrap align-items-center gap-3 border rounded p-3 mb-3"><strong>{device?.name}</strong><span>{device?.host}</span><Badge status={state?.health?.status||'UNKNOWN'}>{statusText[state?.integration_state]||state?.integration_state||'Status belum dimuat'}</Badge><span className="small text-muted">{device?.monitor_method||'Inventaris saja'}{device?.parent_id&&(' · induk: '+(p.inventory.find((d)=>d.id===device.parent_id)?.name||'Belum diketahui'))} · sampel {formatTime(state?.health?.sample_epoch)}</span></div>
      {!categories.length?<div className="alert alert-secondary">{state?.health?.error||'Belum ada sampel kemampuan. Jalankan Uji koneksi; kategori akan muncul setelah backend menghasilkan data aktual.'}</div>:<div className="row g-2 mb-3">{categories.map(([id,label])=><div className="col-6 col-md-4 col-xl-3" key={id}><label className="form-check border rounded p-2 ps-5 h-100"><input className="form-check-input" type="checkbox" checked={allowed.has(id)} disabled={!canManage||busy!==''} onChange={(e)=>toggle(id,e.target.checked)}/><span className="form-check-label">{label}</span></label></div>)}</div>}
      {kv.length>0&&<div className="row g-2 mb-3">{kv.map(([label,value])=><div className="col-6 col-lg-3" key={label}><div className="border rounded p-2 h-100"><small className="text-muted d-block">{label}</small><strong className="text-break">{display(value)}</strong></div></div>)}</div>}
      {canManage&&categories.length>0&&<button className="btn btn-sm btn-outline-primary" disabled={busy!==''} onClick={()=>save({monitor_categories:categories.map(([id])=>id)})}>Tampilkan semua kategori tersedia</button>}
      <DevicePolledDetails key={activeId} state={state} enabled={allowed}/>
      {loading&&<small className="text-muted">Memuat sampel perangkat…</small>}
      {state?.health?.error&&<div className="small text-danger mt-2">Kesalahan polling: {errorText(state.health.error)}</div>}
    </>}
  </Panel>
}
