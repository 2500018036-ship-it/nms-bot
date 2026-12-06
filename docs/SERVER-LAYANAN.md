# Server & Layanan · Dell PowerEdge R710

Modul ini menyatukan Overview, Hardware Monitoring, Storage Monitoring, System Monitoring, Network Monitoring, Fan Monitoring, serta Alerts & Events pada route `/servers`. Fan Monitoring memakai implementasi Server Fan Control yang sudah ada. Browser tidak menjalankan SNMP, SSH, `ipmitool`, SMART, atau Proxmox API secara langsung.

## Sumber data

| Data | Sumber aktual | Jalur ke NMS |
| --- | --- | --- |
| RPM, temperatur BMC, sensor hardware | `ipmitool sensor list` dan Linux `coretemp` | snapshot `theaz-fan` melalui SNMPv3 authPriv |
| CPU, load, RAM, swap, uptime | `/proc` pada Proxmox | snapshot `theaz-server` melalui SNMPv3 authPriv |
| PSU, redundansi, intrusion | `ipmitool -I open sdr type ...` | snapshot `theaz-server` melalui SNMPv3 authPriv |
| Disk, SMART, temperatur, I/O | sysfs, `/proc/diskstats`, `smartctl -j` | snapshot `theaz-server` melalui SNMPv3 authPriv |
| Interface, RX/TX, error, drop, bonding/LACP | sysfs dan `/proc/net/bonding` | snapshot `theaz-server` melalui SNMPv3 authPriv |
| Node, VM/LXC, storage Proxmox | API Proxmox dengan token read-only dan TLS tervalidasi | collector Proxmox backend |
| Perubahan mode atau target kipas | whitelist pengendali yang sudah ada | backend ke forced-command SSH, lalu IPMI lokal |

Field yang tidak dilaporkan perangkat ditampilkan sebagai `N/A`. Sistem tidak mengisi angka simulasi dan tidak menebak arti sensor generik. Pada R710 yang diuji, BMC melaporkan dua sensor `Voltage` 214 V tetapi tidak memberi label AC input, sehingga baris AC input tetap `N/A` dan pembacaan mentah ditampilkan sebagai sensor daya tambahan. `Planar Temp` tidak memiliki nilai, jadi temperatur system board juga `N/A`. Host hanya melaporkan satu disk `sda`, tidak memiliki array mdraid atau pool ZFS, dan utility RAID vendor tidak tersedia, sehingga status hardware RAID belum dapat dibaca.

## Pemasangan collector Proxmox

Prasyarat: konfigurasi Server Fan Control dan akun SNMPv3 `theazfan` sudah aktif sesuai `SERVER-FAN-CONTROL.md`. Jalankan sebagai root di Proxmox:

```bash
apt install smartmontools zfsutils-linux ipmitool snmpd
install -m 0755 deploy/server-monitoring/collect.py /usr/local/sbin/theaz-server-sample
install -m 0644 deploy/server-monitoring/theaz-server-sample.service /etc/systemd/system/
install -m 0644 deploy/server-monitoring/theaz-server-sample.timer /etc/systemd/system/
```

Tambahkan Extend dan OID berikut ke `/etc/snmp/snmpd.conf`. Gabungkan OID ini ke view read-only user yang sama. Jangan membuka UDP 161 di luar alamat backend NMS.

```text
extend -cacheTime 5 theaz-server /usr/bin/cat /run/theaz-server/snapshot
view theazFanRead included .1.3.6.1.4.1.8072.1.3.2.4.1.2.12.116.104.101.97.122.45.115.101.114.118.101.114
```

Aktifkan service, reload SNMP, lalu verifikasi:

```bash
systemctl daemon-reload
systemctl enable --now theaz-server-sample.timer
systemctl start theaz-server-sample.service
systemctl restart snmpd
systemctl status theaz-server-sample.timer
journalctl -u theaz-server-sample.service -n 30 --no-pager
```

Collector memakai lock yang sama dengan guard kipas ketika membaca sensor discrete IPMI. Lock dibatasi waktunya agar monitoring tidak menahan aksi kontrol. Collector tidak mengirim perintah perubahan kipas.

## Konfigurasi backend

Gunakan konfigurasi SNMP dan Proxmox yang sama dengan Server Fan Control, lalu aktifkan collector server:

```dotenv
NMS_SERVER_MONITORING=true
FAN_PROXMOX_HOST=192.168.20.20
FAN_ASSET_ID=dell-r710-pve
FAN_SNMP_USER=theazfan
FAN_SNMP_AUTH=GANTI_RAHASIA
FAN_SNMP_PRIV=GANTI_RAHASIA
PROXMOX_HOST=192.168.20.20
PROXMOX_TOKEN_ID=GANTI_TOKEN_READ_ONLY
PROXMOX_TOKEN_SECRET=GANTI_RAHASIA
PROXMOX_CA_FILE=/path/ke/proxmox-ca.pem
```

Simpan rahasia di environment/secrets host, bukan repository. Beri token Proxmox hak minimum `PVEAuditor` dan tetap validasi sertifikat TLS. Backend mengambil sampel server setiap 40 detik. UI memperbarui tampilan setiap 12 detik dari cache backend. Histori disimpan pada tabel `checks` yang sama dengan monitoring existing.

## Alert dan Telegram

Alert memakai engine event, recovery, cooldown, outbox, maintenance window, dan Telegram transport existing. Kondisi utama meliputi kesehatan sensor IPMI, ECC, PSU/redundansi, intrusion, SMART, temperatur disk, ZFS/mdraid, Proxmox service/API, link slave bond, packet error/drop, dan utilisasi CPU/RAM/swap/storage. Warning umumnya 85%, Critical 95%. Sensor tidak tersedia adalah unknown dan tidak membuat alert palsu. Warning perlu dua sampel berturut-turut. Critical memicu setelah satu sampel. Recovery perlu dua sampel sehat.

Untuk mengaktifkan Telegram, buka System Settings > Telegram sebagai administrator, masukkan bot token, aktifkan transport, dan buat binding Telegram ID dengan `notify` aktif ke akun NMS yang tersedia. Jalankan Test sebelum mengandalkan notifikasi. Tanpa token dan recipient, event tetap tersimpan di Alerts & Events tetapi tidak dapat dikirim ke Telegram.

## Log operasional

Halaman Log dan Pemantauan dipisahkan menjadi tiga cakupan. **Sistem NMS** memuat log runtime yang sudah disanitasi dan tautan audit administratif. **Perangkat Jaringan** memuat event serta hasil pemeriksaan MikroTik, Cisco, TP-Link, dan inventaris bertipe router/switch/access point/firewall. **Server** memuat event serta hasil pemeriksaan Dell R710, Proxmox, VM/LXC, Docker, dan layanan server. Klasifikasi, filter, total, pencarian, dan pagination dijalankan oleh backend berdasarkan target terdaftar. Browser tidak menggandakan atau membuat record log. Remote syslog perangkat tetap ditandai belum aktif sampai receiver dan kebijakan retensinya dikonfigurasi.

## Uji penerimaan

1. Cocokkan RPM dan temperatur dengan `ipmitool -I open sensor list`, `sdr type fan`, dan `sdr type temperature`.
2. Cocokkan PSU/redundansi dan intrusion dengan `ipmitool -I open sdr elist all`.
3. Cocokkan CPU/RAM/load dengan `top`, `free -b`, dan `/proc/loadavg`.
4. Cocokkan SMART serta temperatur disk dengan `smartctl -j -H -A /dev/sda`.
5. Cocokkan interface/bond dengan `ip -s link`, `ethtool`, dan `/proc/net/bonding/bond0`.
6. Pastikan Proxmox API menampilkan node, storage, serta jumlah VM/LXC aktual.
7. Tunggu dua siklus dan pastikan grafik CPU, RAM, swap, temperatur, RX, dan TX bertambah tanpa refresh manual.
8. Uji transisi alert/recovery pada database terisolasi. Jangan memanaskan server atau merusak link produksi hanya untuk memicu alarm.
9. Untuk kontrol kipas, ikuti uji keselamatan di `SERVER-FAN-CONTROL.md` dan selalu kembalikan ke Automatic Mode setelah pengujian.
