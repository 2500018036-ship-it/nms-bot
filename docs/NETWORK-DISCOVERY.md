# Network Discovery

Network Discovery berjalan pada backend saat dashboard dimulai dan setiap 15 menit. Rescan menggunakan subnet yang sama, satu pemindaian dalam satu waktu, dengan jeda minimum 45 detik. Subnet hanya dapat ditetapkan melalui file backend. Maksimum empat subnet IPv4 privat yang tidak tumpang tindih, masing-masing minimal /24 dan maksimal tiga profil SNMP. Pemindaian mengirim SNMP GET baca-saja pada UDP 161 dengan konkurensi 16 host.

Simpan profil di luar repositori dengan izin baca terbatas. Tetapkan `NMS_DISCOVERY_CONFIG` ke path absolut file yang dapat dibaca backend dan `NMS_CREDENTIALS_KEY` ke kunci vault 32 byte yang dienkode Base64. Jika menggunakan Docker, mount file profil sebagai read-only. Contoh format:

```json
[
  {
    "subnet": "192.168.20.0/24",
    "profiles": [
      {"version": "v3", "username": "discovery-ro", "auth_protocol": "sha", "auth_secret": "GANTI", "privacy_secret": "GANTI"},
      {"version": "v2c", "community": "GANTI_DENGAN_COMMUNITY_READ_ONLY"}
    ]
  }
]
```

Aktifkan SNMP baca-saja pada perangkat dan izinkan UDP 161 dari **alamat sumber backend/poller**. Pastikan view SNMP mencakup grup system dan MIB resource yang ingin dipantau. ACL Cisco pada tangkapan layar mengizinkan poller `192.168.20.195` lewat profil read-only. ACL MikroTik pada tangkapan layar menunjuk `192.168.10.200`. Cocokkan keduanya dengan alamat sumber deployment. Gunakan SNMPv3 authPriv bila didukung dan ganti passphrase yang sudah terlihat pada tangkapan layar.

Kandidat dengan respons SNMP terbaru dapat disetujui oleh akun yang memiliki izin pengelolaan inventaris. Kandidat yang hanya muncul pada tabel ARP tetap Pending sampai konfigurasi SNMP dapat digunakan. Approve membuat satu entri inventaris, menyimpan profil SNMP dalam vault, dan mengaktifkan polling setiap 60 detik. Periksa hasilnya di Device Monitoring. Setiap kategori metrik mengikuti dukungan MIB/agent perangkat. VM, container, dan fitur khusus vendor tetap menggunakan collector masing-masing.

Deployment laptop memakai MikroTik `192.168.10.1` sebagai sumber tetangga ARP melalui SNMPv3. `NMS_DISCOVERY_ROUTER` memilih router dan `NMS_DISCOVERY_ROUTER_SUBNETS` membatasi alamat tetangga yang boleh diperiksa. Dalam mode ini pemindaian hanya menyasar alamat /32 yang dikonfigurasi dan tetangga yang dilaporkan router dalam cakupan, tanpa menyapu seluruh subnet. Jika perangkat tetangga membalas ICMP, perangkat tersebut dapat disetujui untuk monitoring keterjangkauan. Identitas TP-Link TL-WR820N dicocokkan dengan MAC LAN yang telah dikenal. Alamat ICMP yang tidak memiliki bukti identitas tetap bertipe generik.

Jika sistem memilih interface yang tidak cocok dengan ACL, backend menerima `NMS_SNMP_SOURCE_MAP`, sebuah objek JSON yang memetakan IP target ke IP sumber lokal. Contoh `{"192.168.10.26":"192.168.10.200"}`. Konfigurasi ini berlaku untuk discovery dan polling SNMP.
