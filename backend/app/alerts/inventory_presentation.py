"""Human incident context from explicit inventory ownership; never guesses root cause."""
import re
import time

def number(value):
    if type(value) not in (int,float):return None
    return str(round(value,1)).replace('.',',')

def trigger_text(key,evidence,issue):
    value=number(evidence.get('value'));threshold=number(evidence.get('threshold'))
    unit=evidence.get('unit') or ('%' if any(token in key for token in (':cpu',':memory',':disk',':storage')) else '')
    if key.startswith('server_r710:'):
        metric=evidence.get('metric') or issue
        reading=evidence.get('reading')
        if reading:return f"Sensor server melaporkan {metric.lower()}: {reading}."
        if value is not None and threshold is not None:
            return f"{metric} terukur {value}{unit}; ambang pemicu {threshold}{unit}."
        if value is not None:return f"{metric} terukur {value}{unit}."
        if evidence.get('value') is not None:return f"{metric}: {evidence['value']}."
        return f"NMS menerima status {evidence.get('status','Warning')} untuk {metric.lower()}. Nilai sensor rinci tidak disertakan pada sampel ini."
    if value is not None and threshold is not None:
        return f"{issue.capitalize()} (terukur {value}{unit}; ambang {threshold}{unit})."
    if value is not None:
        return f"{issue.capitalize()} (nilai terukur {value}{unit})."
    if key.endswith(':availability'):
        status=evidence.get('status','UNKNOWN')
        if status=='DOWN':return 'Perangkat tidak membalas pemeriksaan konektivitas yang digunakan NMS.'
        if status=='DEGRADED':return 'Pemeriksaan mendapat respons, tetapi ada bagian koneksi atau layanan yang bermasalah.'
    if key.endswith(':collector'):
        error=evidence.get('error')
        return 'NMS tidak menerima sampel monitoring terbaru. Kondisi ini sendiri belum membuktikan perangkat mati.'+(f' Detail pemeriksaan: {str(error).replace("_"," ").lower()}.' if error else '')
    if key.startswith('container:'):
        state=evidence.get('state') or evidence.get('health')
        return f"Status container menunjukkan {state}." if state else 'Status container tidak sesuai kondisi berjalan atau pemeriksaan kesehatannya gagal.'
    return f"NMS mendeteksi {issue}. Nilai pemicu tidak tersedia pada catatan ini."

def server_metric(key,evidence):
    if evidence.get('metric'):return str(evidence['metric']).strip()[:100]
    name=key.split(':',1)[-1]
    if name.startswith('cpu_'):return 'Pemakaian CPU'
    if name.startswith('memory_'):return 'Pemakaian RAM'
    if name.startswith('swap_'):return 'Pemakaian swap'
    if name=='sensor_warning':return 'Sensor server melewati batas peringatan'
    if name=='sensor_critical':return 'Sensor server melewati batas kritis'
    if name=='ecc':return 'Kesalahan RAM ECC yang tidak terkoreksi'
    if name=='ecc_corrected':return 'Kesalahan RAM ECC yang berhasil dikoreksi'
    if name=='proxmox':return 'Layanan Proxmox'
    if name.startswith('smart_'):return 'Kesehatan SMART disk '+name.removeprefix('smart_')
    if name.startswith('disk_temp_'):return 'Temperatur disk '+name.rsplit('_',1)[-1]
    if name.startswith('raid_'):return 'Status RAID '+name.removeprefix('raid_')
    if name.startswith('pool_'):return 'Status storage ZFS '+name.removeprefix('pool_')
    if name.startswith('storage_'):return 'Kapasitas storage '+name.rsplit('_',1)[-1]
    if name.startswith('bond_'):return 'Kondisi link jaringan '+name.rsplit('_',1)[-1]
    if name.startswith(('error_','drop_')):return 'Paket jaringan pada '+name.split('_',1)[-1]
    if name=='api':return 'Koneksi API Proxmox'
    if name=='sensor_telemetry':return 'Pembacaan sensor server'
    if name=='collector':return 'Sampel monitoring server'
    return name.replace('_',' ')

def describe(store,item):
    key=item.get('key') or item.get('target') or ''
    evidence=item.get('evidence') or item.get('value') or {}
    if not isinstance(evidence,dict):evidence={}
    if key.startswith('server_r710:'):
        label = 'Dell PowerEdge R710'
        metric = server_metric(key,evidence)
        recovered = item.get('status') in {'RECOVERY','RECOVERED'} or item.get('kind') in {'RECOVERY','RECOVERED'}
        issue=f"kondisi {metric.lower()}" if not recovered else f"{metric.lower()} sudah kembali normal"
        cause=(f"Pemeriksaan terbaru mencatat {metric.lower()} kembali normal."+
               (f" Pembacaan sensor: {evidence['reading']}." if evidence.get('reading') else '')) if recovered else trigger_text(key,evidence,issue)
        return {'display_name':label, 'component':None, 'parent_name':None, 'location':None,
                'description':f'{label}: {metric}'+(' · pulih' if recovered else ' · perlu diperiksa'),
                'recommendations':['Periksa sensor terkait pada Server & Layanan. Jika nilai terus meningkat atau status tetap kritis, lakukan pemeriksaan fisik server.'],
                'impact':'Kondisi sensor dapat menunjukkan risiko panas berlebih atau gangguan komponen; dampaknya bergantung pada sensor yang terlibat.',
                'cause':cause, 'root_cause':'Sumber masalah di balik nilai sensor ini belum dapat dipastikan dari pembacaan monitoring saja.',
                'name_resolved':True, 'technical_key':key, 'duration_seconds':None}
    target=key.split(':',1)[0];devices=store.list('inventory');owner=None;component=None;service=None
    if target.startswith('inventory_'):owner=next((d for d in devices if d['id']==target.removeprefix('inventory_')),None)
    elif target.startswith('service_'):service=store.get('integrations',target.removeprefix('service_'))
    technical=key.split(':',1)[1] if key.startswith(('container:','guest:')) else evidence.get('name','')
    if technical:component=next((d for d in devices if d.get('component_ref')==technical or d.get('parent_id') and d['name']==technical),None)
    if component:owner=component
    if not owner:
        source=store.source(target='docker' if key.startswith('container:') else target)
        if source:owner=next((d for d in devices if d['id']==source[1]),None)
    parent=next((d for d in devices if owner and d['id']==owner.get('parent_id')),None)
    name=(component or service or owner or {}).get('name')
    known=bool(name)
    label=name if known else 'Perangkat atau layanan belum dikenali'
    component_label=component['name'] if component else ('Komponen '+re.sub(r'[_-]+',' ',technical) if technical else None)
    parent_label=parent['name'] if parent else owner['name'] if owner and technical and not component else None
    severity=item.get('severity') or 'WARNING';status=item.get('status') or item.get('kind','')
    if ':cpu' in key:issue='penggunaan CPU melewati ambang';recommendation='Periksa proses aktif, beban kerja dan sampel CPU pada perangkat.'
    elif ':memory' in key:issue='penggunaan memori melewati ambang';recommendation='Periksa pemakaian RAM, proses terbesar dan tekanan memori.'
    elif any(k in key for k in (':disk',':storage')):issue='penggunaan penyimpanan melewati ambang';recommendation='Periksa kapasitas filesystem, pertumbuhan log dan retensi data.'
    elif key.startswith('container:'):issue='komponen container mengalami gangguan';recommendation='Periksa status, health check dan log container pada server induk.'
    elif ':collector' in key:issue='pengumpulan data gagal';recommendation='Periksa kredensial baca-saja, izin protokol dan jalur koneksi dari poller.'
    elif ':availability' in key or key.startswith('network:device:'):issue='tidak merespons pemeriksaan monitoring';recommendation='Periksa daya perangkat, alamat manajemen, konektivitas dan protokol yang digunakan.'
    else:issue='mengalami kejadian monitoring';recommendation='Periksa bukti teknis dan sampel terbaru; penyebab belum terkonfirmasi.'
    recovered=status in {'RECOVERY','RECOVERED'}
    description=f'{label} '+('telah pulih' if recovered else issue)
    if component_label and not component:description+=' pada '+component_label
    if parent_label:description+=' di '+parent_label
    first=item.get('first_seen');end=item.get('resolved_at') or item.get('recovered_at') or time.time()
    cause=(f"Pemeriksaan terbaru menyatakan kondisi {issue} sudah pulih."+
           (f" Nilai terbaru: {number(evidence.get('value'))}{evidence.get('unit') or ''}." if number(evidence.get('value')) is not None else '')) if recovered else trigger_text(key,evidence,issue)
    if ':cpu' in key:impact='Respons perangkat atau layanan dapat melambat bila beban CPU tetap tinggi.'
    elif ':memory' in key:impact='Proses dapat melambat atau gagal berjalan bila memori yang tersedia terus berkurang.'
    elif any(k in key for k in (':disk',':storage')):impact='Aplikasi dapat gagal menyimpan data jika ruang penyimpanan habis.'
    elif key.startswith('container:'):impact='Aplikasi di dalam container mungkin tidak melayani permintaan dengan benar.'
    elif ':collector' in key:impact='Grafik dan status NMS dapat tertinggal karena belum ada sampel terbaru.'
    elif ':availability' in key or key.startswith('network:device:'):impact='Perangkat atau layanan mungkin tidak dapat dijangkau dari jalur pemeriksaan NMS.'
    else:impact='Dampak bergantung pada komponen yang mengalami kondisi ini; periksa pembacaan dan status terbaru.'
    return {'display_name':label,'component':component_label,'parent_name':parent_label,
        'location':(parent or owner or {}).get('location') or None,'description':description,
        'recommendations':[recommendation],'impact':impact,'cause':cause,
        'root_cause':'Penyebab lanjutan belum dapat dipastikan dari data monitoring yang tersedia.','name_resolved':known,
        'technical_key':key,'duration_seconds':max(0,end-first) if type(first) in (int,float) else None}
