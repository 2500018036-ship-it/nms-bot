import { useState } from 'react'
import { useMonitoring } from '../data/useMonitoring'
import { ReportView } from './ReportView'
import { monitoringTargetName } from '../data/monitoringLabels'
export { HealthPage } from './HealthPage'
export function ReportsPage() { const { snapshot } = useMonitoring(); const [target,setTarget] = useState('debian'); const targets=[...new Set(['debian','mikrotik_system','proxmox_resources',...snapshot.checks.map((c)=>c.id)])]; return <><label className="form-label" htmlFor="report-target">Target laporan</label><select id="report-target" className="form-select mb-4" value={target} onChange={(e)=>setTarget(e.target.value)}>{targets.map((id)=><option key={id} value={id}>{monitoringTargetName(snapshot.checks.find((row)=>row.id===id)||{id})}</option>)}</select><ReportView key={target} target={target}/></> }
