# Kriptoloji Projesi — Hızlı Başvuru ve Akış Cheat Sheet

Bu doküman, projedeki tüm dosyaların görevini, mesajın baştan sona nasıl paketlenip yönlendirildiğini, el sıkışma (handshake) ve AES mantığını tek bakışta görmen için hazırlanmıştır.

---

## 1. Hangi Dosya Ne İş Yapıyor? (Dosya Haritası)

| Katman | Dosya | Görevi |
|---|---|---|
| **Giriş Noktası (Server)** | `src/server/main.py` | `config/server.json` okur, `RelayServer` başlatır, güvenli modda Ed25519 fingerprint basar (`--non-interactive` ile systemd uyumlu). |
| **Sunucu Relay & Hub** | `src/server/relay.py` | İstemcileri kaydeder (`client-a`, `client-b`), handshake yürütür, gelen veriyi çözer/yazar/kaydeder ve alıcının anahtarıyla yeniden şifreleyip iletir. |
| **Giriş Noktası (Client CLI)** | `src/clients/client-app/main.py` | Terminal CLI sarmalayıcısı (`ClientCore` kullanır). |
| **Client Core (Soyutlanmış)** | `src/clients/client-app/application/client_core.py` | Terminal I/O'dan bağımsız `ClientCore`; `connected`, `message_received`, `file_progress`, `file_received`, `ack`, `error` event'leri üretir. |
| **Electron IPC Köprüsü** | `src/clients/client-app/client_bridge.py` & `gui-bridge/ipc_bridge.py` | stdin/stdout JSON Lines (`connect`, `send_message`, `send_file`, `run_benchmark`, `run_aes_test`, `get_status`, `disconnect`). |
| **TCP Paketleme (Framing)** | `src/shared/protocol/framing.py` | TCP byte akışını `[4B uzunluk + JSON header + binary payload]` çerçevelerine böler ve birleştirir. |
| **Handshake Sözleşmesi** | `src/shared/protocol/handshake.py` | `register`, `server_public_key`, `key_exchange`, `key_exchange_complete` başlıkları ve wire-byte sayacı. |
| **AES-128-GCM Taşıma** | `src/shared/crypto/aes_gcm.py` | `SecureChannel`: yön baytlı 12B nonce, AAD bağlama, monotonik `seq` replay koruması ve şifreleme/çözme. |
| **Sunucu Kimlik Doğrulama** | `src/shared/crypto/identity.py` | `ServerIdentity`: Ed25519 ile sunucu hello imzalama ve SHA-256 fingerprint sabitleme (`--pinned-fingerprint`). |
| **Ortak Anahtar Değişimi** | `src/shared/crypto/key_exchange.py` | Ortak provider arayüzü (`ServerKeyExchangeProvider` / `ClientKeyExchangeProvider`), transcript hash ve `key_confirm` MAC. |
| **RSA-2048 OAEP** | `src/shared/crypto/rsa_oaep.py` | İstemcinin ürettiği 16B AES anahtarını sunucunun RSA-2048 açık anahtarıyla sarar/açar. |
| **DH-2048 (Group 14)** | `src/shared/crypto/dh_2048.py` | RFC 3526 Group 14 ephemeral DH, $2 \le y \le p-2$ & $y^q \equiv 1 \pmod p$ alt-grup kontrolü + HKDF-SHA256. |
| **ECDH (P-256)** | `src/shared/crypto/ecdh_p256.py` | NIST P-256 ephemeral ECDH, 65B uncompressed point doğrulaması + HKDF-SHA256. |
| **ML-KEM-768 (FIPS 203)** | `src/shared/crypto/ml_kem_768.py` | Kuantum dayanıklı KEM: 1184B açık anahtar + 1088B ciphertext (`cryptography>=50.0.2`) + HKDF-SHA256. |
| **Ölçüm & Benchmark** | `src/shared/crypto/metrics.py` | `Stopwatch`, `KeyExchangeMetrics`, `KeyExchangeMeasurementRecorder` (ms ve wire-byte JSON/CSV export). |
| **Manuel AES (Kütüphanesiz)** | `experiments/manual_aes/mehmet_aes.py`, `yusuf_aes.py` | S-Box, GF(2⁸), ShiftRows, MixColumns, KeyExpansion ile elle yazılmış AES + NIST testleri (`MANUEL_AES_RAPORU.md`). |
| **Ayarlar & AWS Altyapı** | `config/*.json`, `infra/cryptology.service`, `infra/deploy.sh` | Port/IP/chunk ayarları ve AWS Ubuntu EC2 systemd servis kurulumu. |

---

## 2. Uçtan Uca Ana Akış (Başlangıçtan Mesaj Teslimine)

```text
+---------------+          TCP :5050           +------------------+          TCP :5050           +---------------+
|   Client A    | <==========================> |   Relay Server   | <==========================> |   Client B    |
| client-a.json |   Anahtar: K_A (16 B AES)    |   server.json    |   Anahtar: K_B (16 B AES)    | client-b.json |
+---------------+                              +------------------+                              +---------------+
                                                1) K_A ile çözer
                                                2) Ekrana yazar / received/ kaydeder
                                                3) K_B ile yeniden şifreler
```

### Adım 1 — Sunucu Başlatma (`src/server/main.py` -> `RelayServer.start()`)
1. `config/server.json` dosyasından `bind_host` (`0.0.0.0`), `bind_port` (`5050`), `max_file_size_bytes` ve `chunk_size_bytes` okunur.
2. `--mode secure` ise:
   - Sunucu bir **Ed25519 kimlik anahtarı** (`ServerIdentity`) oluşturur ve SHA-256 fingerprint'ini ekrana yazar.
   - Seçilen `--key-exchange` yöntemine göre (`rsa-oaep`, `dh-2048`, `ecdh` veya `ml-kem-768`) provider hazırlanır.
3. TCP soketi dinlemeye başlar; bağlanan her istemci ayrı thread'de `_handle_connection()` ile karşılanır.

### Adım 2 — İstemci Bağlantısı ve Kayıt (`Client.connect()`)
1. Client A (ve Client B) sunucuya TCP bağlantısı açar ve `register` frame'i gönderir (`client_id`, `mode`, `key_exchange`).
2. Sunucu mod/algoritma uyumsuzluğu varsa `error` dönüp bağlantıyı keser; uygunsa `registered` döner.
3. **Downgrade Koruması:** İstemci `secure` moddaysa sunucunun `registered` cevabında mutlaka `mode="secure"` ve aynı `key_exchange` değerini görmek zorundadır; yoksa bağlantıyı anında keser.

### Adım 3 — Anahtar Paylaşımı / Handshake (`_perform_handshake`)
```text
İstemci                                                    Sunucu
   |--- register (mode=secure, key_exchange) ----------------->|
   |<-- registered --------------------------------------------|
   |<-- server_public_key (nonce, id_pub, Ed25519 sig) --------|  payload: RSA PEM | 256B DH | 65B ECDH | 1184B ML-KEM
   |    [Ed25519 imza + opsiyonel fingerprint doğrulama]       |
   |--- key_exchange ----------------------------------------->|  payload: 256B RSA-OAEP | 256B DH | 65B ECDH | 1088B ML-KEM
   |    [Her iki taraf transcript_hash & 16B AES key türetir]  |
   |<-- key_exchange_complete (key_confirm HMAC-SHA256) -------|
   |    [key_confirm doğrulama -> SecureChannel aktif]         |
```
- **`rsa-oaep` ise:** İstemci rastgele 16 byte AES-128 anahtarı üretir (`os.urandom(16)`), sunucunun RSA-2048 açık anahtarıyla OAEP (SHA-256) sarıp yollar; sunucu özel anahtarıyla açar.
- **`dh-2048` ise:** İki taraf da RFC 3526 Group 14 üzerinde taze **ephemeral** anahtar çifti üretir, 256 byte açık değerlerini paylaşır, karşı değerin $2 \le y \le p-2$ ve $y^q \equiv 1 \pmod p$ şartını doğrulayıp `HKDF-SHA256` ile 16 byte AES-128 anahtarı türetir.
- **`ecdh` ise:** İki taraf NIST P-256 üzerinde taze **ephemeral** 65 byte uncompressed nokta paylaşır, eğri üyeliğini doğrular ve `HKDF-SHA256` ile 16 byte AES-128 anahtarı türetir.
- **`ml-kem-768` ise:** Sunucu 1184 byte FIPS 203 encapsulation key yollar; istemci 32 byte shared secret + 1088 byte ciphertext kapsüller; sunucu decapsulate eder ve ikisi de `HKDF-SHA256` ile 16 byte AES-128 anahtarı türetir. Bozuk ciphertext implicit rejection ile farklı anahtar üretir ve `key_confirm` aşamasında yakalanır.
- **Sonuç:** Server'da Client A için `K_A`, Client B için ayrı `K_B` saklanır.

#### 4 Anahtar Dağıtım Yöntemi Karşılaştırma Tablosu

| Yöntem | `server_payload` | `client_payload` | Ephemeral / PFS | AES-128 Türetimi | Kuantum Dayanıklılığı |
|---|---|---|---|---|---|
| `rsa-oaep` | RSA-2048 SPKI PEM | 256 B sarılı anahtar | Hayır (sunucu RSA anahtarı sabit) | Client `os.urandom(16)` | Hayır (Shor algoritmasına açık) |
| `dh-2048` | 256 B ($g^a \bmod p$) | 256 B ($g^b \bmod p$) | Evet (her bağlantıda yeni) | `HKDF-SHA256` + transcript | Hayır (Shor algoritmasına açık) |
| `ecdh` | 65 B P-256 (`0x04\|\|X\|\|Y`) | 65 B P-256 (`0x04\|\|X\|\|Y`) | Evet (her bağlantıda yeni) | `HKDF-SHA256` + transcript | Hayır (Shor algoritmasına açık) |
| `ml-kem-768` | 1184 B encapsulation key | 1088 B ciphertext | Evet (her bağlantıda yeni) | `HKDF-SHA256` + transcript | **Evet (FIPS 203 MLWE kafes tabanlı)** |

### Adım 4 — Mesaj ve PDF Gönderimi (`send_text` / `send_pdf`)
1. **Metin (`text`):**
   - Client A metni UTF-8'e çevirir, `send_application_frame()` içinde `K_A` ile şifreler ve gönderir.
   - Sunucu `K_A` ile çözer, terminale `[SECURE] Decrypted text...` yazar, Client A'ya `ack (ack_stage="server_received")` döner ve aynı metni `K_B` ile yeniden şifreleyip Client B'ye yollar.
   - Client B `K_B` ile çözer, ekrana yazar ve sunucu üzerinden Client A'ya `delivery_ack` → `ack (ack_stage="receiver_delivered")` gönderir.
2. **PDF (`file_start` → `file_chunk` → `file_complete`):**
   - İstemci gönderim öncesi dosyanın `.pdf` olduğunu ve boyut sınırını kontrol edip SHA-256 özetini hesaplar.
   - Güvenli modda `file_start` içindeki dosya adı/boyut/SHA-256 JSON metadata'sı **payload içine alınıp şifrelenir** (Wireshark'ta dosya adı bile görünmez).
   - Dosya `chunk_size_bytes` (varsayılan 4096 B) parçalara bölünür; her parça sırasıyla (`sequence_number`) şifrelenip gönderilir.
   - Sunucu parçaları `K_A` ile çözüp `received/` altına kaydeder, boyut ve SHA-256'yı doğrular, her parçayı `K_B` ile yeniden şifreleyip Client B'ye aktarır.
   - Client B `downloads/` altında dosyayı birleştirip SHA-256 doğrular ve `receiver_delivered` ACK yollar.

---

## 3. Paketleme (Framing) ve Şifreli Payload Anatomisi

TCP sürekli bir bayt akışıdır; tek bir `recv()` çağrısı yarım mesaj ya da iki yapışık mesaj okuyabilir. Bu yüzden `src/shared/protocol/framing.py` her mesajı şu çerçeveye sarar:

```text
+-------------------------+----------------------------------+----------------------------------+
| 4 Byte Big-Endian (!I)  | UTF-8 Compact JSON Header        | Binary Payload                   |
| JSON Header Uzunluğu    | (send_frame otomatik             | (0 .. max_payload_size byte)     |
|                         |  "payload_length" ekler)         |                                  |
+-------------------------+----------------------------------+----------------------------------+
```

- Alıcı tarafta `_receive_exactly()`: önce tam 4 byte okuyup header boyunu öğrenir, sonra tam header'ı okuyup JSON'a çevirir, ardından `payload_length` kadar baytı toplayıp üst katmana verir.

### Güvenli Modda (`SecureChannel`) Payload İçi (+28 Byte Ek Yük)

```text
+------------------------------------------+------------------------+--------------------+
| 12 Byte Nonce                            | Ciphertext             | 16 Byte GCM Tag    |
| [1B Yön] + [3B Rastgele Salt] + [8B seq] | (Plaintext ile aynı B) | (Bütünlük imzası)  |
+------------------------------------------+------------------------+--------------------+
  0x01 = Client -> Server
  0x02 = Server -> Client
```

- **AAD (Şifrelenmez ama bütünlüğü korunur):** Header'daki `encrypted`, `seq`, `message_type`, `sender_id`, `receiver_id`, `message_id`, `file_id`, `sequence_number` alanları AAD olarak GCM'e verilir. Biri yolda `receiver_id` veya `seq` değerini değiştirirse GCM tag doğrulaması hata verir.
- **Replay & Reflection Koruması:**
  - Gelen `seq` mutlaka bir önceki başarılı `seq` değerinden büyük olmalıdır (`seq > _last_recv_counter`). Eski paketi tekrar yollamak reddedilir.
  - Yön baytı (`0x01` vs `0x02`) istemcinin kendi giden paketinin geri kendisine yansıtılmasını (reflection attack) engeller.
  - `_last_recv_counter` yalnızca GCM tag doğrulaması başarılıysa artırılır (bozuk paket sayacı zehirleyemez).

---

## 4. Electron / CLI Katman Ayrımı ve IPC Akışı (`ClientCore` + `client_bridge.py`)

İstemci çekirdeği (`ClientCore`) terminal `input()`/`print()` çağrılarından tamamen ayrılmıştır. Böylece aynı çekirdeği hem CLI hem de Electron kullanabilir:

```text
+--------------------+      stdin / stdout       +----------------------+      on_event()      +-------------------+
| Electron Main      | === JSON Lines (NDJSON) => | client_bridge.py     | -------------------> | ClientCore        |
| (veya test script) | <== yalnızca JSON satır == | (ipc_bridge.py)      | <------------------- | (silent=True)     |
+--------------------+   (loglar sadece stderr)  +----------------------+                      +-------------------+
                                                                                                         |
                                                                                                         v
                                                 +--------------------+      TCP :5050      +-------------------+
                                                 | RelayServer        | <================== | SecureChannel +   |
                                                 | (server/relay.py)  |   [4B+JSON+Payload] | framing.py        |
                                                 +--------------------+                     +-------------------+
```

### IPC Komut → Event Özeti (`docs/IPC_CONTRACT.md`)

| Komut (`stdin`) | Ne Yapar? | Ürettiği Event(ler) (`stdout`) |
|---|---|---|
| `connect` | Sunucuya bağlanır, secure modda handshake yapar | `connected`, `status` |
| `send_message` | Metin mesajı gönderir | (Karşı tarafta `message_received`), gönderende `ack` (`server_received` + `receiver_delivered`) |
| `send_file` | PDF dosyasını chunk'lara bölüp gönderir | `file_progress`, (karşıda `file_received`), `ack` |
| `run_benchmark` | Aktif sohbeti bozmadan izole loopback sunucuda 4 yöntem × N tekrar ölçer, `results/` içine CSV/JSON yazar | `benchmark_result` |
| `run_aes_test` | `mehmet_aes.py` manuel AES ile `cryptography` AES çıktısını ve süresini karşılaştırır | `aes_test_result` |
| `get_status` | Bağlantı durumu, mod, algoritma ve sunucu fingerprint bilgisini döner (gizli anahtar asla dönmez) | `status` |
| `disconnect` | TCP oturumunu ve geçici anahtarları kapatır | `status` |

---

## 5. Kısaca AES — Manuel Adımlar ve Kütüphaneli AES-GCM Farkı

### Manuel AES-128 Nasıl Çalışır? (`experiments/manual_aes/`)
AES sabit **16 byte (128 bit = 4×4 bayt matris)** bloklar üzerinde çalışır; AES-128'de **10 tur** vardır:

1. **KeyExpansion:** 16 byte anahtardan 11 adet round key (Tur 0 .. Tur 10) üretilir.
2. **Başlangıç (Tur 0):** `AddRoundKey` — plaintext blok ile ilk round key XOR'lanır.
3. **1 – 9. Turlar (9 ana tur):**
   - `SubBytes`: Her bayt doğrusal olmayan S-Box tablosundan değiştirilir (karmaşıklık / confusion).
   - `ShiftRows`: 4×4 matrisin satırları sola 0, 1, 2, 3 bayt kaydırılır (yayılma / diffusion).
   - `MixColumns`: Her sütun $GF(2^8)$ sonlu cisminde sabit matrisle çarpılır.
   - `AddRoundKey`: O turun anahtarı XOR'lanır.
4. **10. (Son) Tur:** `SubBytes` → `ShiftRows` → `AddRoundKey` (**`MixColumns` uygulanmaz!**)

### Manuel AES vs Ağdaki Kütüphaneli AES-128-GCM (Neden Farklılar?)

| Özellik | Manuel AES (`experiments/manual_aes`) | Ağ Taşıması (`AES-128-GCM`, `aes_gcm.py`) |
|---|---|---|
| **Çalışma Modu** | ECB veya CBC (blok zincirleme) | GCM (Galois/Counter Mode — AEAD) |
| **Padding** | PKCS#7 gerekir (16 byte katına tamamlama) | **Padding yok** (CTR benzeri akış şifreleme) |
| **IV / Nonce** | CBC'de 16 byte rastgele IV | 12 byte benzersiz nonce (yön + salt + `seq`) |
| **Bütünlük / Doğrulama** | Yok (değiştirilen bit fark edilmez) | **16 byte GCM Tag + AAD** (tek bit değişse reddeder) |
| **Kullanım Amacı** | Tek blok ve CBC/ECB eğitim + NIST doğrulama | Gerçek zamanlı güvenli haberleşme |

---

## 6. Hızlı Çalıştırma ve Test Komutları

### Güvensiz Mod (Wireshark'ta açık okunan baseline)
```powershell
# Terminal 1 (Server — script veya modül olarak ikisi de çalışır)
python src/server/main.py --config config/server.json --mode insecure
# veya: python -m src.server.main --config config/server.json --mode insecure
# Terminal 2 (Client B)
python src/clients/client-app/main.py --config config/client-b.json --mode insecure --downloads downloads-b
# Terminal 3 (Client A)
python src/clients/client-app/main.py --config config/client-a.json --mode insecure --downloads downloads-a
```

### Güvenli Mod (`rsa-oaep`, `dh-2048`, `ecdh` veya `ml-kem-768`)
```powershell
# Terminal 1 (Server)
python src/server/main.py --config config/server.json --mode secure --key-exchange ml-kem-768
# Terminal 2 (Client B)
python src/clients/client-app/main.py --config config/client-b.json --mode secure --key-exchange ml-kem-768 --downloads downloads-b
# Terminal 3 (Client A)
python src/clients/client-app/main.py --config config/client-a.json --mode secure --key-exchange ml-kem-768 --downloads downloads-a
```
*PDF göndermek için Client A terminalinde:* `/file "C:\yol\ornek.pdf"` — *Çıkış için:* `/quit`

### Electron IPC Köprüsünü Başlatma (JSON Lines stdin/stdout)
```powershell
python src/clients/client-app/client_bridge.py
```

### Tüm Testleri Çalıştırma (123 test)
```powershell
python -m pytest -v
```

---

## 7. Sunumda Hoca Sorarsa Hızlı Cevaplar

- **"RSA/DH/ECDH/ML-KEM veriyi mi şifreliyor?"** → Hayır. Dört yöntem de yalnızca 16 byte'lık **AES-128 oturum anahtarını** kurmak için kullanılır; metin ve PDF parçalarının tamamı **AES-128-GCM** ile şifrelenir.
- **"Client A ile Client B aynı AES anahtarını mı kullanıyor?"** → Hayır, E2EE değildir. Client A sunucuyla $K_A$, Client B sunucuyla $K_B$ kurar. Sunucu $K_A$ ile çözer (ekrana yazar/PDF kaydeder), $K_B$ ile yeniden şifreleyip Client B'ye iletir.
- **"Hangileri kuantuma dayanıklı ve neden?"** → `rsa-oaep`, `dh-2048` ve `ecdh` çarpanlara ayırma / ayrık logaritma problemlerine dayandığı için Shor algoritmasına karşı kırılgandır. Yalnızca **ML-KEM-768 (FIPS 203)** kafes (MLWE) tabanlı olduğu için kuantum bilgisayarlara karşı dayanıklıdır.
- **"ML-KEM ciphertext bozulursa neden hata fırlatmadan farklı anahtar çıkıyor?"** → ML-KEM standardı gereği implicit rejection uygular; bozuk ciphertext farklı bir paylaşılan sır üretir. Biz bunu handshake sonundaki `key_confirm` HMAC doğrulamasıyla yakalayıp bağlantıyı hemen reddediyoruz.
- **"Neden `ClientCore` ile `client_bridge.py` ayrıldı?"** → Terminal I/O (`input`/`print`) ile ağ/kripto mantığını ayırmak için. Electron `client_bridge.py` üzerinden `stdout`'ta saf JSON Lines event'leri okur; loglar `stderr`'e gider ve `run_benchmark` aktif sohbeti bozmadan izole loopback oturumda çalışır.
- **"Wireshark'ta neden 28 byte fazla veri görünüyor?"** → AES-128-GCM her frame payload'unun başına 12 byte nonce ve sonuna 16 byte authentication tag eklediği için tam +28 byte ek yük vardır.
- **"Manuel AES çıktısı neden kütüphaneli AES-GCM çıktısıyla birebir aynı hex değil?"** → Manuel kod tek blok ECB veya PKCS#7 padding'li CBC kullanır; ağdaki kütüphaneli AES ise padding gerektirmeyen GCM modunu, 12B nonce'u ve 16B doğrulama tag'ini kullanır. Tek blok ECB modunda ise manuel AES çıktımız `cryptography` ve NIST FIPS-197 test vektörleriyle %100 birebir eşleşir.
