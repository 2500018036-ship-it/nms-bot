# Server Fan Control

Halaman **Server Fan Control** ada di Ruang Kerja. Satu instance backend melayani satu Dell PowerEdge R710. Backend membaca RPM, temperatur, dan sensor hardware melalui SNMPv3 authPriv pada Proxmox. Net-SNMP Extend menyajikan snapshot aktual dari `ipmitool sensor list`. SSH dengan host key yang dipin mengirim aksi yang sudah divalidasi ke Proxmox. Pengendali lokal mengeksekusi IPMI melalui antarmuka sistem `open`, sehingga port LAN IPMI dan kredensial iDRAC tidak diperlukan. Akses baca mengikuti izin `monitor.read`. Perubahan memerlukan peran Server Administrator, Administrator, atau Super Administrator.

## 1. Siapkan Proxmox

Jalankan sebagai root pada R710 fisik yang menjalankan Proxmox. Kerjakan pengujian kontrol dalam jendela pemeliharaan dengan akses konsol iDRAC.

```bash
apt install ipmitool snmpd snmp sudo openssh-server
modprobe ipmi_si
modprobe ipmi_devintf
ipmitool -I open mc info
ipmitool -I open sdr type fan
ipmitool -I open sdr type temperature
ipmitool -I open sensor list
ipmitool -I open sdr elist all
```

Jika modul belum dimuat otomatis setelah reboot, tambahkan `ipmi_si` dan `ipmi_devintf` masing-masing pada satu baris di `/etc/modules-load.d/theaz-fan.conf`. Verifikasi model dari inventaris/iDRAC, dan pastikan perangkat IPMI lokal serta perintah OEM didukung oleh firmware. Jalankan perintah Automatic Mode sebagai pemeriksaan pertama.

```bash
ipmitool -I open raw 0x30 0x30 0x01 0x01
install -m 0755 deploy/fan-control/fan_host.py /usr/local/sbin/theaz-fan-host
install -m 0600 deploy/fan-control/policy.example.json /etc/theaz-fan.json
install -m 0644 deploy/fan-control/theaz-fan-guard.service /etc/systemd/system/
```

Profil contoh disiapkan untuk `pve` di `192.168.20.20`. Profil mewajibkan `Ambient Temp` dari IPMI dan minimal delapan pembacaan suhu CPU dari Linux `coretemp` karena sensor CPU di iDRAC host ini berstatus Disabled. Keduanya dikirim ke NMS melalui SNMPv3. Verifikasi bahwa driver menyediakan pembacaan di `/sys/class/hwmon`. Jalankan `modprobe coretemp` jika driver belum dimuat. Jika perlu, tambahkan `coretemp` ke konfigurasi pemuatan modul saat boot.

Edit `/etc/theaz-fan.json` jika identitas aset atau jumlah sensor yang diharapkan berbeda. Pakai nama persis dari kolom pertama `sensor list` untuk `required_temperatures`. Tetapkan ambang global dan batas minimum sesuai hasil uji pendinginan host. Contoh menetapkan Warning 65 °C, Critical 75 °C, dan minimum 40%. Ambang sensor dari BMC yang lebih rendah berlaku lebih dulu. UI tetap menawarkan 20–100% dan Apply dibatasi oleh konfigurasi host. Mulai pengujian manual pada 100%.

```bash
systemctl daemon-reload
systemctl enable --now theaz-fan-guard.service
systemctl status theaz-fan-guard.service
journalctl -u theaz-fan-guard.service -n 30
```

Untuk monitoring saja, pasang `theaz-fan-monitor.service` sebagai pengganti guard dan jalankan `systemctl enable --now theaz-fan-monitor.service`. Layanan ini menerbitkan data SNMP tanpa mengirim perintah perubahan kipas. Sebelum beralih dari mode monitoring saja ke guard untuk kontrol manual, jalankan `systemctl disable --now theaz-fan-monitor.service` dan lanjutkan langkah pengaturan SSH.

## 2. Aktifkan SNMPv3

Buat user Net-SNMP dengan SHA dan AES. Jika membuat user dengan direktif `createUser`, hentikan snmpd lebih dulu dan tambahkan baris berikut ke penyimpanan persisten `/var/lib/snmp/snmpd.conf`. Gunakan dua passphrase panjang yang berbeda dan pertahankan izin file yang ketat. Net-SNMP akan mengonversi direktif ini ke akun USM saat start.

```text
createUser theazfan SHA "GANTI_AUTH_PASSPHRASE" AES "GANTI_PRIV_PASSPHRASE"
```

Tambahkan konfigurasi berikut ke `/etc/snmp/snmpd.conf`. Sesuaikan pengaturan `agentAddress` yang sudah ada agar socket juga menerima permintaan pada IP manajemen Proxmox. Batasi UDP 161 ke alamat sumber aktual backend NMS melalui firewall.

```text
extend -cacheTime 5 theaz-fan /usr/bin/cat /run/theaz-fan/snmp.txt
view theazFanRead included .1.3.6.1.4.1.8072.1.3.2.4.1.2.9.116.104.101.97.122.45.102.97.110
rouser theazfan priv -V theazFanRead
```

Mulai kembali snmpd. Dari jaringan backend, gunakan `snmpwalk` dengan opsi SNMPv3 `-l authPriv -u theazfan -a SHA -x AES`, konfigurasi passphrase pada `~/.snmp/snmp.conf` berizin 0600, dan kueri IP Proxmox pada OID `theazFanRead` di atas. Respons yang benar memuat checksum dan payload per baris. Backend memvalidasi checksum, ID aset, dan umur snapshot sebelum menampilkan data. Sinkronkan waktu Proxmox dan NMS.

## 3. Hubungkan backend NMS ke pengendali

Buat akun sistem khusus di Proxmox tanpa kata sandi login dan dengan shell `/bin/sh` untuk menjalankan forced command. Buat key Ed25519 khusus untuk backend. Simpan hanya public key pada Proxmox di `/etc/ssh/theaz-fan.authorized_keys`, milik root. Batasi TCP SSH ke jalur manajemen tepercaya. Pertahankan akses SSH administratif saat mengubah konfigurasi.

```bash
useradd --system --no-create-home --shell /bin/sh theaz-fan
visudo -f /etc/sudoers.d/theaz-fan
```

Isi sudoers dengan satu izin untuk menjalankan subperintah `control`. Akun mengirim permintaan JSON via stdin dan tidak diberi izin untuk menjalankan `ipmitool` secara bebas.

```sudoers
theaz-fan ALL=(root) NOPASSWD: /usr/local/sbin/theaz-fan-host control
```

Tambahkan blok berikut ke akhir konfigurasi SSH, atau gunakan drop-in dengan cakupan Match yang benar. Jalankan `sshd -t` dan reload SSH sebelum menguji akun.

```sshconfig
Match User theaz-fan
    AuthorizedKeysFile /etc/ssh/theaz-fan.authorized_keys
    AuthenticationMethods publickey
    ForceCommand /usr/bin/sudo -n /usr/local/sbin/theaz-fan-host control
    DisableForwarding yes
    PermitTTY no
    PermitUserRC no
```

Di mesin backend, isi variabel dari `deploy/fan-control/backend.env.example` pada `backend/.env`. Isi `FAN_PROXMOX_HOST` dengan IP atau nama DNS manajemen yang dipakai oleh SNMP dan SSH. `FAN_ASSET_ID` harus sama persis dengan kebijakan host. Untuk Compose, letakkan private key dan `known_hosts` dalam `backend/fan-secrets/` atau gunakan penyimpanan rahasia di luar repo. Pastikan private key hanya dapat dibaca UID backend 10001 dan verifikasi fingerprint host key dari konsol Proxmox sebelum menyimpannya. Gunakan format `[host]:port` pada `known_hosts` jika port SSH bukan 22. Jangan commit rahasia tersebut.

```bash
docker compose -f backend/compose.yaml -f deploy/fan-control/compose.override.yaml up -d --build
```

Ikuti panduan [Deploy THEAZ NMS](PRODUCTION-DEPLOYMENT.md) untuk frontend. Untuk dev, gunakan `VITE_NMS_API_ENABLED=true`, `VITE_NMS_API_BASE=/nms-api`, dan `NMS_API_TARGET` yang mengarah ke backend atau tunnel lokal, lalu jalankan `npm ci` dan `npm run dev`. Variabel `VITE_*` bersifat publik. Semua kredensial fitur berada di host/backend. Login melalui gateway seperti biasa.

Pada backend baru, konfigurasi `DASHBOARD_PASSWORD` untuk akun baca `nms` dan `DASHBOARD_ADMIN_PASSWORD` untuk bootstrap akun `admin`. Pada backend yang sudah memiliki akun, gunakan peran yang diizinkan. Preview lokal di laptop akan menampilkan status belum dikonfigurasi sampai backend menerima pengaturan host dan layanan SNMP/IPMI tersedia.

Dashboard laptop menggunakan `DASHBOARD_ADMIN_ONLY=true`. Dalam mode ini hanya akun `admin` yang dapat login dan sesi pengguna lain dicabut. Untuk menerapkan mode yang sama saat deploy, aktifkan variabel tersebut pada backend dan atur `VITE_NMS_ADMIN_ONLY=true` saat build frontend. Untuk Docker, teruskan `--build-arg VITE_NMS_ADMIN_ONLY=true`.

## 4. Uji penerimaan pada R710

1. Buka Server Fan Control. Cocokkan ID aset dan hostname Proxmox. Pastikan SNMP dan IPMI menunjukkan **Terhubung**. Cocokkan RPM, pembacaan CPU, temperatur lain, dan status SDR dengan empat perintah baca pada langkah 1. Perbedaan kecil mungkin terjadi karena waktu sampel berbeda.
2. Login sebagai Viewer. Halaman tetap membaca data dan kontrol perubahan tersembunyi. Login sebagai Server Administrator. Pilih 100%, klik Apply, periksa konfirmasi, kemudian terapkan. Cocokkan hasil, mode, persentase, dan waktu dengan log pengendali dan perubahan RPM berikutnya.
3. Ulangi dengan persentase lain yang telah dinyatakan aman pada host. Uji nilai di bawah minimum dan batalkan dialog untuk memastikan keduanya tidak mengubah mode. Kembalikan ke **Automatic Mode** dan ulangi dengan **Emergency Auto**. Verifikasi RPM melalui SNMP dan periksa log audit dashboard.
4. Dengan akses konsol aktif, hentikan guard saat Manual Mode aktif. Pastikan `ExecStopPost` menjalankan Auto, lalu mulai kembali guard. Untuk menguji jalur Warning/Critical tanpa memanaskan server, gunakan ambang pengujian sementara berdasarkan pembacaan aktual dan langsung pulihkan konfigurasi operasional. Pastikan manual ditolak dan guard memulihkan Auto ketika ambang terlampaui.
5. Putuskan akses SNMP dari backend saat Auto aktif. Pastikan data kedaluwarsa disembunyikan, Apply diblokir, dan Emergency Auto masih dapat dikirim melalui SSH jika jalurnya aktif. Pulihkan SNMP. Periksa halaman server, Proxmox, perangkat, dan log yang sudah digunakan sebelum perubahan.

Mode yang tampil adalah status perintah terakhir yang tercatat oleh pengendali karena perintah OEM ini tidak menyediakan pembacaan balik mode. Verifikasi perubahan fisik menggunakan RPM. Guard memeriksa sampel secara berkala dan meminta Automatic Mode jika temperatur memberi peringatan, kesehatan sensor memburuk, sampel proteksi gagal, atau layanan berhenti. Jika BMC tidak dapat menerima perintah, dashboard menampilkan status yang belum terverifikasi dan guard yang aktif mencoba kembali. Jika SSH atau BMC bermasalah, gunakan konsol Proxmox/iDRAC untuk memastikan kondisi fisik. Audit aksi dashboard ada di log audit NMS. Catatan fallback tersedia di journal Proxmox.

## Portal dan inventaris Proxmox

Laptop menggunakan `NMS_ACCESS_DIRECT=true` untuk menampilkan tautan GUI terverifikasi dari Portal Akses tanpa menjalankan broker browser. Browser tetap perlu menjangkau jaringan manajemen dan menggunakan akun Proxmox milik pengguna. Deployment dengan broker tetap menggunakan `NMS_ACCESS_ENABLED=true`.

Collector Proxmox terpisah dari monitoring kipas. Konfigurasikan `PROXMOX_HOST`, `PROXMOX_TOKEN_ID`, `PROXMOX_TOKEN_SECRET`, serta `PROXMOX_CA_FILE`. Jika alamat koneksi berupa IP dan sertifikat memakai DNS SAN, atur `PROXMOX_TLS_SERVER_NAME` ke nama DNS pada sertifikat, misalnya `pve.local` untuk host ini. TLS tetap memverifikasi identitas server dan CA.
