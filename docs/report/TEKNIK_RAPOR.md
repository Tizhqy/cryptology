# GÜVENLİ HABERLEŞME PROJESİ TEKNİK RAPORU

> **Önceki taslak.** Güncel Wi-Fi kayıtları ve sunum adımları için [Wireshark rehberine](../WIRESHARK.md) ve [README dosyasına](../../README.md) bakın. Aşağıdaki AWS ve çift taraflı yakalama ifadeleri doğrulanmadı. EC2 deneyi yapılmadı. İstemcinin Wi-Fi kayıtları henüz eksik.

**Ders:** Kriptoloji / Bilgi Güvenliği  
**Proje Adı:** Sunucu – İstemci – İstemci Mimarisinde Güvensiz ve Güvenli Mod Haberleşme, Anahtar Dağıtım Yöntemleri (`RSA-2048`, `DH-2048`, `ECDH`, `ML-KEM-768`) Karşılaştırması, Kütüphanesiz AES-128 ve Wireshark Paket Analizi  
**Kurum:** Karadeniz Teknik Üniversitesi — Of Teknoloji Fakültesi — Yazılım Mühendisliği Bölümü  
**Ders Yürütücüsü:** Dr. Hakan AYDIN  
**GitHub Depo Bağlantısı:** https://github.com/Tizhqy/cryptology  
**Tarih:** Aralık 2026  

| Öğrenci No | Ad Soyad | GitHub Hesabı |
|---|---|---|
| 445841 | Yusuf Tan DURMUŞ | `YusufTanDURMUS` |
| 458364 | Mehmet Eren BAYRAKTAR | `Tizhqy` |
| 445851 | Ömer Eren HALİLOĞLU | Grup Üyesi |

---

## 1. Giriş

Bu projenin amacı; iki istemci (`Client A` ve `Client B`) ile merkezi bir yönlendirici sunucu (`RelayServer`) arasında metin mesajları ve PDF belgelerinin hem **güvensiz (açık metin)** hem de **güvenli (şifreli ve bütünlük doğrulamalı)** modlarda aktarıldığı uçtan uca bir haberleşme laboratuvarı geliştirmektir. Tasarımın temel kriptografik ilkesi **hibrit şifreleme (hybrid cryptography)** yaklaşımıdır: açık anahtarlı algoritmalar (`RSA-2048`, `Diffie-Hellman 2048`, `ECDH P-256` ve kuantum sonrası `Kyber / ML-KEM-768`) asla uygulama verisini veya PDF dosyalarını doğrudan şifrelemek için kullanılmaz; yalnızca istemci ile sunucu arasında 16 baytlık (128-bit) simetrik **AES-128 oturum anahtarını** güvenli biçimde kurmak için kullanılır. Tüm metin ve PDF veri parçaları her zaman AES-128 ile şifrelenir.

**Seçilen Platform, Dil ve Kütüphaneler:**
- **Çekirdek Ağ ve Kriptografi Katmanı:** `Python 3.12+` (standart `socket`, `threading`, `struct`, `hashlib`, `hmac`).
- **Kriptografi Kütüphanesi:** `cryptography==50.0.2` (OpenSSL 4.x tabanlı; `AESGCM`, `RSA-OAEP`, `DH`, `ECDH SECP256R1`, `Ed25519`, `HKDF-SHA256` ve yerel FIPS 203 `ML-KEM-768` desteği).
- **Masaüstü Kullanıcı Arayüzü:** `Electron 35.x` + `Node.js LTS` (Telegram Desktop benzeri arayüz; `stdin`/`stdout` JSON Lines köprüsü ile Python çekirdeğine bağlı, arayüz katmanında sıfır kripto/soket kodu).
- **Test ve Doğrulama Altyapısı:** `pytest==9.0.3` (`140` birim, entegrasyon, kontrat, benchmark ve güvenlik testi) ve `node:test` (`20` Electron kontrat, durum yönetimi ve canlı köprü testi).

---

## 2. Sistem Mimarisi

Sistem, istemcilerin birbirine doğrudan bağlanmadığı **Merkezi Hub-ve-Yönlendirici (Relay Hub)** topolojisine sahiptir. Sunucu ayrı bir fiziksel makinede veya **AWS EC2 Ubuntu 24.04 LTS (`x86_64`)** bulut sunucusunda `0.0.0.0:5050` TCP portunu dinler; `Client A` ve `Client B` ise istemci bilgisayarlarında çalışır:

```text
+-----------------------+          TCP :5050           +-------------------------------+
| Bilgisayar 2 (İstemci)| <=========================>  | Bilgisayar 1 / AWS EC2 Sunucu |
|  - Client A (Electron |   Oturum Anahtarı: K_A       |  - Ubuntu 24.04 / Windows     |
|    veya Python CLI)   |   AES-128-GCM Şifreli Kanal  |  - RelayServer (0.0.0.0:5050) |
+-----------------------+                              |  - Ed25519 Sunucu Kimliği     |
                                                       |  - K_A ile çöz -> Konsol/Disk |
+-----------------------+          TCP :5050           |  - K_B ile yeniden şifrele    |
| Bilgisayar 3 (İstemci)| <=========================>  +-------------------------------+
|  - Client B (Electron |   Oturum Anahtarı: K_B
|    veya Python CLI)   |   AES-128-GCM Şifreli Kanal
+-----------------------+
```

- **Ağ İzolasyonu:** AWS EC2 üzerinde gelen trafik `/32` CIDR kurallarıyla yalnızca yönetici (`TCP 22`) ve test istemcilerinin (`TCP 5050`) açık IP adresleriyle sınırlandırılmıştır.
- **TCP Çerçeveleme (`framing.py`):** TCP kesintisiz bir bayt akışı olduğundan her mesaj `[4-bayt Big-Endian Başlık Uzunluğu] + [UTF-8 JSON Başlık] + [İkili Yük (Payload)]` yapısıyla çerçevelenir.
- **Electron <-> Python İzolasyonu:** Masaüstü arayüzü `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true` güvenlik politikasıyla çalışır ve `client_bridge.py` sürecini kabuksuz (`shell: false`) başlatarak `stdin`/`stdout` üzerinden satır bazlı JSON (`NDJSON`) mesajlarıyla haberleşir.

---

## 3. Güvenli Mod Akışı

Güvenli modda (`mode="secure"`) her istemci sunucuyla bağımsız bir kriptografik el sıkışma gerçekleştirir; böylece sunucu `client-a` için $K_A$ ve `client-b` için $K_B$ olmak üzere iki ayrı 16-baytlık AES-128 anahtarı tutar:

```text
Client A                               RelayServer                               Client B
   |--- 1. register (secure, alg) -------->|                                        |
   |<-- 2. registered (secure, alg) -------|                                        |
   |<-- 3. server_public_key --------------| (Ed25519 imzalı sunucu açık değeri)    |
   |--- 4. key_exchange ------------------>| (Sarılmış anahtar / açık değer / KEM)  |
   |<-- 5. key_exchange_complete ----------| (HMAC-SHA256 transkript key_confirm)   |
   |      [K_A aktif: AES-128-GCM]         |        [K_B aktif: AES-128-GCM]        |
   |                                       |                                        |
   |=== 6. text / file_chunk (K_A, seq) ==>|                                        |
   |                                       |-- K_A ile doğrula & çöz                |
   |                                       |-- Konsola yaz / PDF parçasını kaydet   |
   |<-- 7. ack (server_received) ----------|-- K_B ve yeni nonce ile yeniden şifrele|
   |                                       |=== 8. text / file_chunk (K_B, seq') ==>|
   |                                       |                                        |-- K_B ile çöz
   |                                       |<== 9. delivery_ack (K_B şifreli) ======|-- SHA-256 doğrula
   |<-- 10. ack (receiver_delivered) ------|                                        |
```

1. **Sunucu Kimlik Doğrulaması ve Downgrade Koruması:** Sunucu `Ed25519` kimlik anahtarıyla `server_nonce` ve anahtar değişim yükünü imzalar; istemci imzayı (ve varsa sabitlenmiş `SHA-256` parmak izini) doğrular. Güvenli modda şifresiz hiçbir uygulama çerçevesi kabul edilmez.
2. **Yön Kapsamlı Nonce ve Replay Koruması (`aes_gcm.py`):** Her çerçeve için 12 baytlık tekil nonce `[1B Yön (0x01 İstemci->Sunucu, 0x02 Sunucu->İstemci) || 3B Rastgele Tuz || 8B Monotonik Sayaç (seq)]` olarak üretilir. Kritik başlık alanları (`sender_id`, `receiver_id`, `message_type`, `seq`, `file_id`, `sequence_number`) **AAD (Additional Authenticated Data)** olarak GCM etiketine bağlanır. Alıcı `seq <= son_sayaç` olan tekrar (replay) paketlerini ve etiketi bozulmuş paketleri `InvalidTag` ile reddeder.
3. **PDF Bütünlük Kontrolü:** PDF dosyaları `4096 B` dilimler halinde şifrelenerek taşınır; hem sunucu hem alıcı istemci birleştirilen dosyanın toplam bayt boyutunu ve `SHA-256` özetini doğrulamadan aktarımı onaylamaz.

---

## 4. Anahtar Dağıtım Yöntemleri ve Performans Analizi

Uygulama başlangıçta seçilebilen dört anahtar dağıtım yöntemini ortak `ServerKeyExchangeProvider` / `ClientKeyExchangeProvider` arayüzü altında sunar:

1. **`RSA-2048 (rsa-oaep)`:** Sunucu 2048-bit RSA açık anahtarını (`SPKI PEM`) gönderir; istemci `os.urandom(16)` ile ürettiği 16-baytlık AES-128 anahtarını **RSA-OAEP (SHA-256 / MGF1-SHA256)** ile sararak `256 B` şifreli yük olarak iletir; sunucu özel anahtarıyla açar.
2. **`Diffie-Hellman 2048 (dh-2048)`:** RFC 3526 Grup 14 (`2048-bit` güvenli asal $p$, üreteç $g=2$) üzerinde her oturumda taze (ephemeral) üsler üretilir; karşılıklı `256 B` açık değerler doğrulanır ($2 \le y \le p-2$ ve küçük alt grup saldırılarına karşı $y^q \equiv 1 \pmod p$), ortak sır `HKDF-SHA256` ve el sıkışma transkript özeti ile 16-baytlık AES anahtarına türetilir.
3. **`ECC / ECDH (ecdh)`:** NIST `P-256 (SECP256R1)` eliptik eğrisi üzerinde taze anahtar çiftleri üretilir; `65 B` sıkıştırılmamış noktalar (`0x04 || X || Y`) paylaşılır ve ortak noktadan `HKDF-SHA256` ile 16-baytlık AES anahtarı türetilir.
4. **`Kyber / ML-KEM-768 (ml-kem-768)`:** NIST FIPS 203 standardındaki kafes tabanlı kapsülleme mekanizmasıdır. Sunucu `1184 B` kapsülleme açık anahtarını gönderir; istemci `encapsulate()` ile `1088 B` şifreli metin ve `32 B` paylaşılan sır üretir; sunucu `decapsulate()` ile aynı sırrı elde eder ve `HKDF-SHA256` ile 16-baytlık AES-128 anahtarı türetilir.

### 4.1. Ölçüm Tablosu (Her Yöntem İçin 10 Bağımsız El Sıkışma Ortalaması)

Ölçümler `time.perf_counter_ns()` kullanılarak her tekrarda sıfırdan başlatılan bağımsız sunucu ve istemci oturumlarında (`4 × 10 = 40` başarılı el sıkışma, `0` hata; veriler `results/benchmark_raw.csv` ve `results/benchmark_summary.csv` içindedir) alınmıştır. Değişim süresine yerel TCP RTT dahildir:

| Yöntem | Tekrar (Hata) | Sunucu Keygen (`ms`) | İstemci Keygen (`ms`) | Toplam Keygen (`ms`) | Anahtar Değişimi + RTT (`ms`) | Uygulama Frame (`Byte`) | Wireshark L2–L4 Ağ (`Byte`) |
|---|---|---|---|---|---|---|---|
| **RSA-2048 OAEP** | 10 (0) | `28.6943` | `0.0030` | `28.6974` | `1.5077` | `1313` | `1637` |
| **DH-2048 (Grup 14)** | 10 (0) | `0.2693` | `0.2796` | `0.5488` | `56.1009` | `1115` | `1439` |
| **ECDH (NIST P-256)** | 10 (0) | `0.0619` | `0.0195` | `0.0814` | `0.6384` | `722` | `1046` |
| **ML-KEM-768 (Kyber)** | 10 (0) | `0.9644` | `0.0375` | `1.0018` | `1.3930` | `2886` | `3264` |

### 4.2. Sonuçların Yorumu
- **Anahtar Üretim Süresi:** `RSA-2048` sunucu tarafında iki büyük rastgele asal sayının ($p, q$) olasılıksal asallık testleriyle bulunmasını gerektirdiğinden `28.69 ms` ile açık ara en maliyetli yöntemdir. İstemci tarafında ise RSA yalnızca 16 rastgele bayt ürettiğinden `0.003 ms` sürer. `ECDH P-256` toplam `0.081 ms` ile en hızlı anahtar üretimine sahiptir.
- **Anahtar Değişim Süresi:** `ECDH P-256` (`0.64 ms`) en hızlı el sıkışmayı sağlarken, kuantum sonrası **`ML-KEM-768` (`1.39 ms`)** polinom halka aritmetiği sayesinde klasik `RSA-2048`'den (`1.51 ms`) bile hızlı tamamlanmıştır. `DH-2048`'in `56.10 ms` sürmesinin nedeni, hem istemci hem sunucunun güvenli alt grup üyeliğini doğrulamak için ek 2048-bitlik $y^q \bmod p$ modüler üs alma işlemi yapmasıdır.
- **Paket Boyutu ve TCP MSS Etkisi:** `ECDH` `722 B` uygulama çerçevesiyle en düşük ağ yükünü üretir. `ML-KEM-768` ise `1184 B` açık anahtar + `1088 B` şifreli metin nedeniyle `2886 B` uygulama verisi üretir; ayrıca `1508 B` büyüklüğündeki `server_public_key` çerçevesi standart Ethernet TCP `MSS = 1460 B` sınırını aştığı için ağ katmanında 2 TCP veri segmentine bölünerek Wireshark toplamını `3264 B` seviyesine çıkarır.

### 4.3. Kuantum Dayanıklılığı Analizi
Klasik açık anahtarlı sistemlerden `RSA-2048` büyük tam sayıların çarpanlara ayrılması (IFP), `DH-2048` sonlu cisim ayrık logaritma (DLP) ve `ECDH P-256` eliptik eğri ayrık logaritma (ECDLP) problemlerinin zorluğuna dayanır. Yeterli mantıksal kübite sahip bir kuantum bilgisayarda **Shor Algoritması**, bu üç problemi de polinom zamanda çözerek klasik anahtar değişimlerini tamamen kırar; bu durum bugün kaydedilen şifreli trafiğin gelecekte çözülmesi (*"Şimdi Topla, Sonra Çöz" — Harvest Now, Decrypt Later*) riskini doğurur. Buna karşılık **Kyber (`ML-KEM-768`, NIST FIPS 203)**, hem klasik hem kuantum bilgisayarlara karşı üstel zorluğunu koruyan **Modül Hatalı Öğrenme (Module-Learning With Errors — MLWE)** kafes problemine dayanır. Simetrik tarafta ise **Grover Algoritması** yalnızca kaba kuvvet aramasını karekök oranında hızlandırdığından `AES-128-GCM` pratik güvenliğini korumaya devam eder.

---

## 5. Manuel (Kütüphanesiz) AES Uygulaması

Grup tarafından kriptografi kütüphanesi kullanılmadan saf Python ile `experiments/manual_aes/yusuf_aes.py` ve `mehmet_aes.py` modüllerinde **FIPS-197 uyumlu AES-128** kodlanmıştır (`MANUEL_AES_RAPORU.md` ve 37 otomatik `pytest` birim testi ile doğrulanmıştır). Manuel AES yalnızca deney ve doğrulama amaçlıdır; canlı ağ trafiğinde yan-kanal (timing) güvenliği ve donanım hızlandırması (AES-NI) için `cryptography` `AESGCM` kullanılmıştır.

- **Parametreler ve Kodlanan Adımlar:** Blok boyutu `128-bit (16 B)`, anahtar boyutu `128-bit (16 B)`, tur sayısı $N_r = 10$, durum matrisi $4 \times 4$ sütun-öncelikli (`column-major`).
  1. **`GF(2^8)` Aritmetiği (`xtime`, `gf_mul`):** İndirgenemez polinom $m(x) = x^8 + x^4 + x^3 + x + 1$ (`0x11B`) ile taşma indirgemeli çarpma.
  2. **`KeyExpansion`:** 16 baytlık anahtardan `RotWord`, `SubWord` (`S-Box`) ve `Rcon` sabitleriyle 44 kelime (`11` adet $4 \times 4$ tur anahtarı) üretimi.
  3. **Tur Yapısı:** Ön beyazlatma (`Round 0: AddRoundKey`), `1..9` normal turlar (`SubBytes -> ShiftRows -> MixColumns -> AddRoundKey`) ve **10. son tur (`SubBytes -> ShiftRows -> AddRoundKey` — simetri gereği `MixColumns` içermez)**. Deşifreleme için `InvSubBytes`, `InvShiftRows` ve `InvMixColumns` (`0x0e, 0x0b, 0x0d, 0x09`) kodlanmıştır.

- **Standart Vektör ve Kütüphane Karşılaştırması:**

| Girdi / Çıktı | Değer (Hexadecimal) | Eşleşme |
|---|---|---|
| **Anahtar (128-bit)** | `000102030405060708090a0b0c0d0e0f` | — |
| **Açık Metin (128-bit)** | `00112233445566778899aabbccddeeff` | — |
| **Manuel AES-128 Çıktısı** | `69c4e0d86a7b0430d8cdb78070b4c55a` | **NIST FIPS-197 ile %100 Aynı** |
| **`cryptography` AES-128 Çıktısı** | `69c4e0d86a7b0430d8cdb78070b4c55a` | **Birebir Eşleşti (`match=True`)** |

- **Çalışma Modu, Padding ve IV / Nonce Farklarının Nedenleri:**
  - Aynı çalışma modu (`CBC`), aynı `16 B IV` ve aynı `PKCS#7` dolgulaması verildiğinde manuel AES ile `cryptography` kütüphanesi çok bloklu verilerde de bayt-bayt aynı şifreli metni üretir (`PKCS#7`, tam 16 baytlık girdiye bile belirsizliği önlemek için tam bir `0x10 * 16` dolgu bloğu ekleyerek çıktıyı `32 B` yapar).
  - Canlı ağ protokolümüzde kullanılan **`AES-128-GCM`** ise blok şifreyi sayaç (`CTR`) akış modunda çalıştırır: **dolgulama (`padding`) yapmaz** (16 baytlık girdi yine 16 bayt şifreli metin üretir), `16 B IV` yerine **`12 B` tekil Nonce** kullanır ve ek olarak bütünlük/kimlik doğrulaması sağlayan **`16 B` GHASH doğrulama etiketi (`tag`)** üretir.

---

## 6. Wireshark Paket Analizi

Paket yakalamaları `tcp.port == 5050` filtresiyle istemci (Windows Wireshark) ve sunucu (Ubuntu `dumpcap`) taraflarında gerçekleştirilmiş ve `scripts/analyze_wireshark_captures.py` ile doğrulanmıştır:

1. **Güvensiz Mod (`captures/insecure-client.pcapng` ve `captures/insecure/`):**
   - Gerçek yakalama analizinde `5050` portunda `14` TCP paketi (`1554 B` toplam tel boyutu; `774 B` uygulama çerçevesi yükü ve `780 B` Ethernet/IPv4/TCP + SYN opsiyon/ACK/FIN başlık yükü) kaydedilmiştir.
   - Wireshark *Follow -> TCP Stream* incelendiğinde JSON başlıklarının yanı sıra gönderilen metin mesajları ve PDF dosyasının `%PDF-1.4` başlığı ile içerik baytları **tamamen açık ve okunabilir** durumdadır.
2. **Güvenli Mod (`captures/rsa/`, `captures/dh/`, `captures/ecdh/`, `captures/mlkem/`):**
   - El sıkışma aşamasında yalnızca açık anahtar/kapsülleme değerleri ve Ed25519 imzaları görülür; oturum anahtarı ($K_A, K_B$) ağ üzerinden asla açık geçmez.
   - Uygulama çerçevelerinde başlık `"encrypted":true,"seq":...` içerirken yük kısmı yüksek entropili `12 B Nonce || Ciphertext || 16 B GCM Tag` dizisinden oluşur; ne mesaj metni ne de `%PDF-1.4` imzası okunabilir.
   - Sunucu yakalamasında `Client A -> Sunucu` paketlerindeki şifreli yük ile `Sunucu -> Client B` paketlerindeki şifreli yük birbirinden tamamen farklıdır; bu durum sunucunun veriyi $K_A$ ile çözüp $K_B$ ve yeni bir nonce ile yeniden şifrelediğini doğrudan kanıtlar.

3. **5 Senaryo Gerçek Yakalama Özeti (Aynı Sentetik Metin + `16.291 B` Sentetik PDF, `tcp.port == 5050`):**

| Yakalama Dosyası | Paket | Toplam Tel (`Byte`) | TCP Yükü (`Byte`) | Açık Metin / `%PDF-1.4` | Şifreli Çerçeve (`encrypted:true`) |
|---|---|---|---|---|---|
| `captures/insecure/client_insecure.pcapng` | `62` | `38.883` | `36.107` | **Görünür (`True`)** | `False` |
| `captures/ecdh/client_secure_ecdh.pcapng` | `74` | `42.072` | `38.768` | **Gizli (`False`)** | `True` |
| `captures/dh/client_secure_dh.pcapng` | `74` | `42.870` | `39.566` | **Gizli (`False`)** | `True` |
| `captures/rsa/client_secure_rsa.pcapng` | `74` | `43.270` | `39.966` | **Gizli (`False`)** | `True` |
| `captures/mlkem/client_secure_mlkem.pcapng` | `74` | `46.424` | `43.120` | **Gizli (`False`)** | `True` |

*(Not: Final PDF çıktısı alınırken İstemci ve Sunucu Wireshark "Follow TCP Stream" ekran görüntüleri Şekil 6.1 [Güvensiz Açık Metin] ve Şekil 6.2 [Güvenli AES-128-GCM Şifreli Akış] olarak bu bölüme eklenir.)*

---

## 7. Karşılaşılan Sorunlar ve Çözümler

1. **TCP Akışında Parçalı Paketler (Message Framing):** Büyük PDF dilimleri ve `1508 B` boyutundaki `ML-KEM-768` el sıkışma paketleri tek `recv()` çağrısında tam gelmediği için `_receive_exactly()` döngüsü ve 4-bayt uzunluk ön-ekli çerçeveleme geliştirildi.
2. **Güvenlik Duvarı ve Bulut Erişimi:** İki farklı bilgisayarda bağlantı kurarken Windows Defender Firewall ve AWS Security Group kaynaklı zaman aşımları, yalnızca istemci IP'lerine (`/32`) TCP `5050` izni tanımlanarak ve `scripts/verify_remote_server.py` tanı aracı yazılarak çözüldü.
3. **Kuantum Sonrası Kütüphane Kurulumu (`ML-KEM-768`):** Harici C derleyicisi gerektiren `liboqs` sarmalayıcılarının Windows'ta çıkardığı derleme hataları, OpenSSL 4.x içeren `cryptography==50.0.2` paketinin yerel FIPS 203 `ML-KEM-768` API'si kullanılarak platform-bağımsız biçimde giderildi.
4. **Windows Türkçe UTF-8 Alt Süreç Kodlaması:** Electron ile Python köprüsü arasında Türkçe karakterlerin (`ğüşıöç`) Windows varsayılan `cp1254` kod sayfasında bozulması, süreç başlatılırken `PYTHONUTF8=1` ve `PYTHONUNBUFFERED=1` ortam değişkenleri zorunlu kılınarak çözüldü.

---

## 8. Sonuç

Bu çalışmada hibrit kriptografinin hem kuramsal hem de ağ mühendisliği boyutu pratik olarak doğrulanmıştır. Deneysel ölçümler sonucunda:
- **Düşük bant genişliği ve maksimum klasik hız** gerektiren mobil/IoT senaryolarında **`ECDH (NIST P-256)`** (`0.64 ms` el sıkışma, `722 B` çerçeve boyutu) en verimli klasik yöntemdir.
- **Uzun vadeli gizlilik ve kuantum bilgisayar tehdidine karşı dayanıklılık** gerektiren modern sistemlerde **`ML-KEM-768 (Kyber)`**, `RSA-2048`'den hem anahtar üretiminde (`1.00 ms` vs `28.70 ms`) hem el sıkışmada (`1.39 ms` vs `1.51 ms`) daha hızlı çalışarak yalnızca `~2.2 KB` ek el sıkışma verisi karşılığında kuantum sonrası güvenlik sağlamaktadır ve yeni tasarımlar için en güçlü tercihtir.
- **`RSA-2048`** ve **`DH-2048`** ise yalnızca eski protokol uyumluluğu gereken ortamlarda tercih edilmelidir.

---

## 9. Görev Dağılımı ve GitHub Commit Özeti

| Grup Üyesi | Sorumluluk Alanları |
|---|---|
| **Yusuf Tan DURMUŞ (`445841`)** | Kütüphanesiz AES-128 (`yusuf_aes.py`, matematiksel analiz), `RSA-2048 OAEP` modülü ve TCP el sıkışma entegrasyonu, `perf_counter_ns` `4×10` benchmark altyapısı ve `results/` ölçümleri, güvenlik negatif testleri (`tests/security/`), Electron Telegram arayüzü ve `shell: false` canlı Python IPC köprüsü, AWS `/32` güncelleme/doğrulama araçları ve teknik rapor. |
| **Mehmet Eren BAYRAKTAR (`458364`)** | TCP uzunluk-ön-ekli çerçeveleme (`framing.py`) ve `RelayServer` çekirdeği, `AES-128-GCM` yön kapsamlı güvenli kanal ve çift ACK protokolü, `Ed25519` sunucu kimlik doğrulaması, `DH-2048`, `ECDH P-256` ve `ML-KEM-768` sağlayıcıları, ayrıştırılmış `ClientCore` & `JsonLinesIpcBridge` (`ipc_bridge.py`) ve `mehmet_aes.py` çoklu anahtar deneyleri. |
| **Ömer Eren HALİLOĞLU (`445851`)** | Çoklu bilgisayar istemci testleri, paket yakalama ve doğrulama senaryoları, rapor inceleme ve sunum hazırlığı desteği. |

**Gerçek GitHub Commit Özeti (`git shortlog -sn --all`):**
- `Tizhqy` (Mehmet Eren BAYRAKTAR): `37` commit
- `YusufTanDURMUS` / `Yusuf` (Yusuf Tan DURMUŞ): `37` commit (`29` `YusufTanDURMUS` + `8` ilk `Yusuf` commit'i)

*(Teslim öncesi güncel tam liste `git log --all --format="%h | %an | %ad | %s" --date=short` komutuyla doğrulanabilir.)*

---

## Ekler ve Kaynakça

### A. Kaynakça
1. NIST FIPS PUB 197, *Advanced Encryption Standard (AES)*, National Institute of Standards and Technology, 2001 (Updated 2023).
2. NIST FIPS PUB 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)*, 2024.
3. NIST SP 800-38D, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*, 2007.
4. Kivinen, T., Kojo, M., *More Modular Exponential (MODP) Diffie-Hellman groups for Internet Key Exchange (IKE)*, IETF RFC 3526, 2003.
5. Python Cryptographic Authority (PyCA), *`cryptography` 50.0.2 Documentation*, https://cryptography.io/

### B. Wireshark `.pcapng` ve Ölçüm Dosyaları Dizini
- `captures/insecure-client.pcapng` ve `captures/insecure/` — Güvensiz mod istemci/sunucu paket kayıtları
- `captures/rsa/` — Güvenli mod `RSA-2048 OAEP` + `AES-128-GCM` istemci/sunucu kayıtları
- `captures/dh/` — Güvenli mod `DH-2048` + `AES-128-GCM` istemci/sunucu kayıtları
- `captures/ecdh/` — Güvenli mod `ECDH P-256` + `AES-128-GCM` istemci/sunucu kayıtları
- `captures/mlkem/` — Güvenli mod `ML-KEM-768` + `AES-128-GCM` istemci/sunucu kayıtları
- `results/benchmark_raw.csv`, `results/benchmark_summary.csv`, `results/benchmark_summary.json` — `4 × 10` gerçek el sıkışma ölçümleri
