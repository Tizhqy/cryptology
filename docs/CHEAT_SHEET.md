# Kriptoloji Projesi — Sade Anlatım + Detaylı Teknik Cheat Sheet

Bu doküman **iki kısımdan** oluşur:
- **Bölüm A (Üst Kısım — Sade Anlatım):** Teknik jargona boğulmadan 2 dakikada ana mantığı, unutulan kavramların düz Türkçe anlamını, mesajı yazınca güvensiz/güvenli modda arkada ne olduğunu ve anahtarların nerede durduğunu anlatır.
- **Bölüm B (Alt Kısım — Detaylı Teknik Referans):** Tüm dosyaların görev haritası, protokol/handshake diyagramları, framing bayt anatomisi, IPC komut tablosu, manuel AES turları, komutlar ve savunma soru-cevaplarının tam teknik halidir.

---

# BÖLÜM A — SADE ANLATIM (ANA MANTIK & KAVRAMLAR)

## A.1. İki Dakikada Büyük Resim (Sistem Ne Yapıyor?)

Projede **3 parça** var: **Client A**, **Sunucu (RelayServer)** ve **Client B**.
Client A ile Client B birbirine doğrudan bağlanmaz; her şey ortadaki **Sunucu** üzerinden geçer.

```text
[Client A]  <--- TCP (Port 5050) --->  [Relay Sunucu]  <--- TCP (Port 5050) --->  [Client B]
(Electron UI                            (Python)                                  (Electron UI
 + Python Core)                                                                    + Python Core)
```

- **İki çalışma modu var:**
  1. **Güvensiz Mod (`insecure`):** Mesajlar ve PDF'ler şifresiz (açık metin) gider. Wireshark'la bakan biri mesajı da `%PDF-1.4` dosya içeriğini de okur.
  2. **Güvenli Mod (`secure`):** Önce 4 yöntemden biriyle (`RSA-2048`, `DH-2048`, `ECDH`, `ML-KEM-768 / Kyber`) bir **AES-128 oturum anahtarı** kurulur; sonra tüm mesajlar ve PDF parçaları **AES-128-GCM** ile şifrelenerek taşınır. Wireshark'ta sadece anlamsız rastgele baytlar görünür.
- **Masaüstü uygulaması neden 2 parça (Electron + Python)?**
  - **Electron:** Sadece Telegram benzeri **ekran / arayüz**dür. Şifreleme yapmaz, TCP soketi açmaz.
  - **Python (`client_bridge.py` + `ClientCore`):** Ağ bağlantısını, el sıkışmayı, AES şifrelemeyi/çözmeyi ve PDF doğrulamayı yapan **asıl motor**dur.

---

## A.2. Unutulan Kavramlar Sözlüğü (Düz Türkçe)

| Kavram | Sade Anlamı (Bizim Projede Ne İşe Yarıyor?) |
|---|---|
| **IPC** *(Inter-Process Communication)* | İki ayrı programın birbiriyle konuşması. Bizde **Electron** (ekran) ile **Python** (motor) ayrı süreçler; aralarında `stdin` / `stdout` üzerinden satır satır JSON (**JSON Lines / NDJSON**) yazışarak haberleşiyorlar. |
| **Framing** *(Çerçeveleme)* | TCP veriyi "su borusu" gibi kesintisiz bayt akışı olarak gönderir; iki mesaj birbirine yapışabilir ya da bir mesaj yarım gelebilir. Karışmasın diye her mesajı `[4 bayt başlık boyu] + [JSON başlık] + [asıl veri]` paketine sarıyoruz (`framing.py`). |
| **Handshake** *(El Sıkışma)* | Mesajlaşmaya başlamadan önce istemci ile sunucunun *"kimsin, hangi mod/algoritma kullanacağız, ortak AES anahtarımız ne?"* diye anlaştığı ilk konuşma. |
| **Hibrit Şifreleme** | `RSA`, `DH`, `ECDH`, `ML-KEM-768` gibi yöntemler büyük mesaj/PDF şifrelemek için değil, **sadece 16 baytlık AES-128 oturum anahtarını güvenle paylaşmak için** kullanılır. Asıl veri hep hızlı olan **AES-128** ile şifrelenir. |
| **AES-128-GCM** | Veriyi 16 baytlık (128-bit) anahtarla hem **şifreleyen** hem de yolda kurcalanıp kurcalanmadığını **doğrulayan** simetrik şifreleme modu (padding gerektirmez). |
| **Nonce (12 Bayt)** | Her şifreli pakette tek sefer kullanılan sayı. Aynı mesajı iki kere göndersen bile şifreli hali farklı çıkar. Bizde `[1B Yön (Client→Server / Server→Client) + 3B Rastgele Tuz + 8B Artan Sayaç (seq)]` yapısında. |
| **GCM Tag (16 Bayt)** | Şifreli verinin sonuna eklenen bütünlük mührü. Yolda 1 bit bile değişirse alıcı bunu fark edip paketi reddeder. (**12B Nonce + 16B Tag = her şifreli pakette +28 bayt ek yük.**) |
| **AAD** *(Additional Authenticated Data)* | Şifrelenmeyen ama değiştirilirse GCM Tag'i bozan başlık alanları (`sender_id`, `receiver_id`, `seq`, `message_type` vb.). Biri yolda alıcı adını veya sıra numarasını değiştiremez. |
| **Replay Saldırısı & Koruması** | Saldırganın eski bir şifreli paketi kopyalayıp tekrar yollaması. Her pakette artan `seq` sayacı tutuyoruz; alıcı `seq <= son_sayaç` olan eski paketi anında reddediyor. |
| **Downgrade Koruması** | Saldırganın bağlantıyı gizlice güvenli moddan güvensiz moda düşürmeye çalışması. İstemci `secure` açıldıysa, sunucudan `secure` ve aynı algoritma onayı gelmezse veya şifresiz paket gelirse bağlantıyı kesiyor. |
| **Ed25519 İmza & Fingerprint** | Sunucunun sahte olmadığını kanıtlayan kimlik imzası. Sunucu el sıkışmada gönderdiği veriyi imzalar; istemci imzayı (ve girilmişse SHA-256 parmak izini) doğrular. |
| **HKDF-SHA256 & Transcript Hash** | DH, ECDH ve ML-KEM'de çıkan ham ortak sırrı, el sıkışma konuşmasının özetiyle (*transcript hash*) karıştırıp temiz bir **16 baytlık AES-128 anahtarına** dönüştüren fonksiyon. |
| **Key Confirm (HMAC)** | El sıkışmanın sonunda sunucunun *"ikimiz gerçekten aynı AES anahtarını bulduk"* diye yolladığı doğrulama kodu. |
| **Chunking** *(Parçalama)* | PDF dosyasını tek seferde değil **4096 baytlık (4 KB)** dilimler halinde sırayla (`file_start` → `file_chunk` → `file_complete`) göndermek. |
| **SHA-256** | Dosyanın dijital parmak izi. Gönderirken hesaplanır, sunucu ve alıcı PDF'i birleştirince tekrar hesaplar; tek bayt bile bozulsa eşleşmez ve hata verir. |
| **ACK (Çift Tik Mantığı)** | Onay bildirimi. `server_received` = tek tik (sunucu aldı), `receiver_delivered` = çift tik (karşı istemci aldı ve doğruladı). |
| **Ephemeral / PFS** *(İleri Gizlilik)* | Her bağlantıda tek kullanımlık taze anahtar üretmek. `DH`, `ECDH` ve `ML-KEM`'de var; `RSA`'da sunucu anahtarı sabit olduğu için yok. |
| **ML-KEM-768 (Kyber) — Tam Olarak Ne İşe Yarar?** | **Kuantum sonrası anahtar kurulumu** (veri değil, sadece 16B AES-128 anahtarı kurmak için). 3 adımda çalışır: (1) Sunucu `1184 B` açık kapsülleme anahtarı yollar → (2) İstemci `encapsulate()` ile `32 B` ortak sır + `1088 B` şifreli kapsül (`ciphertext`) üretir ve kapsülü yollar → (3) Sunucu `decapsulate()` ile aynı `32 B` sırrı açar; ikisi de `HKDF-SHA256` ile aynı `16 B` AES-128 anahtarını türetir. Bozuk kapsülde hata fırlatmaz, **implicit rejection** ile farklı sır üretir; bunu `key_confirm` MAC yakalar. Klasik yöntemler (`RSA`, `DH`, `ECDH`) **Shor algoritmasına** açıkken `ML-KEM-768` (FIPS 203) kafes matematiği (*MLWE*) sayesinde kuantum bilgisayarlara dayanıklıdır. Bizde `cryptography==50.0.2` (OpenSSL 4.x) içindeki yerel modülle çalışır. |
| **RSA-2048 OAEP** | Klasik anahtar taşıma: İstemci rastgele `16 B` AES-128 anahtarı üretir, sunucunun `2048-bit` açık anahtarıyla şifreleyip (`256 B`) yollar. **OAEP (SHA-256)** padding'i aynı anahtarın her seferinde farklı şifreli görünmesini sağlar ve seçilmiş ciphertext saldırılarını engeller. Sunucu anahtarı sabit olduğundan PFS yoktur. |
| **DH-2048 (RFC 3526 Grup 14)** | İki taraf büyük güvenli asal $p$ üzerinde taze açık değer (`256 B`) değiştirir ve ortak sırrı kendi hesaplar. Bizde küçük alt-grup saldırılarına karşı iki taraf da $2 \le y \le p-2$ ve $y^q \equiv 1 \pmod p$ doğrulaması yapar (bu modüler üs alma yüzünden değişim süresi ~`56 ms`). |
| **ECDH (NIST P-256)** | Diffie-Hellman'ın eliptik eğri üzerindeki hali. Çok daha küçük anahtarla (`65 B`) aynı güvenlik seviyesini verir; klasik yöntemlerde en hızlı (`0.64 ms`) ve en az veri harcayan (`722 B`) seçenektir. |
| **MITM (Ortadaki Adam) & Fingerprint Pinning** | Saldırganın istemci ile sunucu arasına girip kendini sunucu gibi tanıtması. Tek başına *"imza geçerli"* demek yetmez, çünkü sahte sunucu da **kendi** anahtarıyla geçerli imza atabilir! İstemci ayarlarına gerçek sunucunun 64 karakterlik `Ed25519` **SHA-256 parmak izini (fingerprint)** sabitlersen (`pinning`), sahte sunucu anında reddedilir. |
| **Reflection (Yansıtma) Saldırısı** | Saldırganın senin gönderdiğin şifreli paketi yakalayıp aynen geri sana yollaması. Nonce'un ilk baytı yönü (`0x01` İstemci→Sunucu, `0x02` Sunucu→İstemci) tuttuğu için yansıtılan paket anında reddedilir. |
| **Manuel AES Kavramları** | `S-Box`: Her baytı doğrusal olmayan tabloyla değiştirme (`SubBytes`, karmaşıklık). `ShiftRows`: Satırları 0/1/2/3 bayt sola kaydırma (yayılma). `MixColumns`: Sütunları **`GF(2^8)`** (Sonlu cisim / Galois alanı) sabit matrisiyle çarpma (**10. son turda yok!**). `PKCS#7`: CBC/ECB modunda veriyi 16B katına tamamlamak için eklenen dolgu (GCM'de padding yok). |
| **TCP MSS (1460 B) & Follow TCP Stream** | Standart Ethernet'te tek bir TCP segmentinin taşıyabildiği maksimum yük `1460 B` (`MSS`). `ML-KEM-768`'in `1495 B` boyutundaki `server_public_key` çerçevesi bunu aştığı için 2 segmente bölünür. Wireshark'ta *Follow → TCP Stream* tüm akışı tek pencerede birleştirir. |

---

## A.3. Mesajı Yazıp Enter'a Basınca Arkada Neler Oluyor?

### Senaryo 1 — Güvensiz Mod (`insecure`)
1. Client A ekranında (Electron) `"Merhaba"` yazıp Enter'a basarsın.
2. Electron bunu **IPC** (`stdin` JSON satırı) ile kendi bilgisayarındaki Python sürecine (`client_bridge.py` → `ClientCore`) iletir.
3. Python şifreleme **yapmaz**; sadece `framing.py` ile `[4B uzunluk + JSON başlık + "Merhaba" baytları]` şeklinde paketler ve TCP :5050'den sunucuya yollar.
   - *Bu anda Wireshark baksa `"Merhaba"` kelimesini (PDF ise `%PDF-1.4` içeriğini) direkt okur.*
4. Sunucu paketi alır, konsola düz metin olarak yazar, Client A'ya **"sunucu aldı" (`server_received`)** ACK'si döner ve paketi aynen Client B'ye yollar.
5. Client B'nin Python süreci paketi alır, IPC (`stdout` JSON satırı) ile Electron ekranına verir; ayrıca sunucu üzerinden Client A'ya **"alıcıya ulaştı" (`receiver_delivered`)** ACK'si gider.

### Senaryo 2 — Güvenli Mod (`secure`)

**Önce bağlantı & el sıkışma (Handshake):**
- Client A sunucuya bağlanır, seçilen yöntemle (`RSA-2048` / `DH-2048` / `ECDH` / `ML-KEM-768`) sunucuyla ortak bir 16 baytlık AES anahtarı (**`K_A`**) kurar.
- Client B sunucuya bağlanır, o da sunucuyla **tamamen ayrı** bir 16 baytlık AES anahtarı (**`K_B`**) kurar.
- *(Önemli: Client A ile Client B aynı anahtarı paylaşmaz — uçtan uca / E2EE değil, sunucu merkezli "hop-by-hop" mimaridir.)*

```text
Client A  ======[ K_A ile şifreli ]======>  Relay Sunucu  ======[ K_B ile şifreli ]======>  Client B
                                            1) K_A ile çözer (ekrana yazar / PDF kaydeder)
                                            2) K_B + YENİ NONCE ile yeniden şifreler
```

**Sonra `"Merhaba"` yazıp Enter'a basınca:**
1. **Electron (A) → IPC → Python (A):** Düz metin `"Merhaba"` sadece bilgisayar içi IPC'den Python'a gider.
2. **Python (A) şifreler:** `ClientCore` RAM'de duran **`K_A`** anahtarını ve `SecureChannel` sayacını kullanır. Yeni bir **12B nonce** üretir, başlığı **AAD** olarak bağlar, `"Merhaba"`yı **AES-128-GCM** ile şifreleyip sonuna **16B Tag** ekler.
3. **Framing → TCP :5050:** Paket sunucuya gider.
   - *Wireshark'ta sadece `"encrypted":true, "seq":1` başlığı ve arkasında okunamayan rastgele şifreli baytlar görünür.*
4. **Sunucu çözer ve kaydeder:** `RelayServer` RAM'de duran **`K_A`** ile önce Tag, AAD, yön ve `seq` kontrolünü yapar (hata/replay varsa reddeder), sonra çözer; metni konsola basar (PDF ise `received/` klasörüne kaydedip SHA-256 doğrular) ve Client A'ya **1. ACK (`server_received`)** yollar.
5. **Sunucu yeniden şifreler:** Aynı metni bu sefer Client B'nin **`K_B`** anahtarı ve **yepyeni bir nonce** ile tekrar şifreler ve Client B'ye gönderir.
   - *Bu yüzden sunucu tarafı Wireshark yakalamasında A→Sunucu şifreli baytları ile Sunucu→B şifreli baytları birbirinden tamamen farklıdır.*
6. **Python (B) çözer → Electron (B) gösterir:** Client B'nin Python'ı **`K_B`** ile doğrular/çözer, düz metni IPC ile Electron'a verir (PDF ise `downloads/` altına kaydedip SHA-256 doğrular) ve şifreli `delivery_ack` yollar → Client A ekranında **çift tik (`receiver_delivered`)** görünür.

---

## A.4. Anahtarlar Nerede Duruyor? Electron Tarafına Geçiyor mu?

> **Hayır! Gerçek oturum anahtarları (AES-128) ve özel (private) anahtarlar Electron tarafına ASLA geçmez.**

| Bileşen | Anahtarlar Burada mı? | Detay |
|---|---|---|
| **Client Python (`ClientCore` / `SecureChannel`)** | **EVET — Sadece RAM'de** | 16B `session_key` (`K_A` veya `K_B`) ve geçici el sıkışma özel anahtarları sadece Python sürecinin RAM belleğinde durur. Diske yazılmaz; bağlantı kapanınca (`disconnect` / `close()`) `None` yapılarak bellekten temizlenir. |
| **Sunucu Python (`RelayServer`)** | **EVET — Sadece RAM'de** | Sunucu kendi Ed25519 kimlik anahtarını ve her bağlı istemcinin oturum anahtarını (`_session_keys["client-a"] = K_A`, `_session_keys["client-b"] = K_B`) RAM'de tutar; istemci çıkınca siler. |
| **Electron Arayüzü (Main / Preload / Renderer)** | **HAYIR — Asla geçmez** | IPC'den sadece mesaj metni, dosya ilerlemesi/SHA-256, ACK, benchmark metrikleri ve gizli olmayan durum bilgisi (`mode`, `algorithm`, `server_fingerprint`, `session_established: true/false`) geçer. |

- **Ek koruma:** Python (`ipc_bridge.py`) zaten anahtar basmaz; üstüne Electron (`ipc-contract.js` → `sanitizeEventPayload()`) yasaklı anahtar alanlarını (`session_key`, `private_key`, `shared_secret`, `aes_key`, PEM blokları vb.) filtreler; pencere `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, `shell: false` ile çalışır.
- **Tek ince istisna:** Arayüzdeki eğitim amaçlı **"Manuel AES Testi" (`run_aes_test`)** modalında kullanıcının girdiği herkese açık NIST test vektörü (`000102030405060708090a0b0c0d0e0f`) Electron → Python yönünde test girdisi olarak gider; canlı oturum anahtarlarıyla hiçbir ilgisi yoktur.

---

## A.5. Gerçek 4×10 Benchmark Özeti (`results/benchmark_summary.csv`)

*Yerel TCP RTT dahil, `time.perf_counter_ns()`, her yöntem için 10 bağımsız el sıkışma (`40` deneme, `0` hata):*

| Yöntem | Toplam Keygen (`ms`) | Değişim + RTT (`ms`) | Uygulama Frame (`B`) | Tahmini Ethernet toplamı (`B`) | Akılda Kalacak Özet |
|---|---|---|---|---|---|
| **RSA-2048 OAEP** | `28.70` *(en yavaş)* | `1.51` | `1313` | `1637` | Sunucuda iki büyük asal sayı üretimi pahalı |
| **DH-2048 (G14)** | `0.55` | `56.10` *(en yavaş)* | `1115` | `1439` | İki taraflı $y^q \equiv 1 \pmod p$ alt-grup doğrulaması yüzünden değişim uzun |
| **ECDH (P-256)** | **`0.08`** *(en hızlı)* | **`0.64`** *(en hızlı)* | **`722`** *(en küçük)* | **`1046`** | Klasik yöntemler içinde en hızlı ve en hafif |
| **ML-KEM-768 (Kyber)** | `1.00` | `1.39` *(RSA'dan hızlı)* | `2886` *(en büyük)* | `3264` | Kuantum sonrası anahtar kurulumu. `1495 B` sunucu çerçevesi, `MSS 1460 B` varsayımında 2 segmente ayrılır. |

---

## A.6. Canlı Sunucu Terminal Akışı (`/insecure`, `/status`, `/mitm-demo`)

Sunucuyu kapatıp açmaya gerek kalmadan `server> ` terminalinden canlı mod değiştirebilir, parmak izini kontrol edebilir ve çevrimdışı MITM demosunu çalıştırabilirsin (`src/server/main.py`):

| Komut | Ne Yapar? |
|---|---|
| `/insecure` | Sunucuyu şifresiz (açık metin) moda alır ve eski bağlantıları kapatır. |
| `/secure <alg>` | Sunucuyu güvenli moda + seçilen yönteme alır (`rsa-oaep`, `dh-2048`, `ecdh`, `ml-kem-768`). Eski bağlantılar güvenlik için sıfırlanır. |
| `/status` | Aktif adres/port, mod, algoritma, bağlı istemci listesi ve **64 karakterlik tam `Ed25519 Fingerprint`** değerini gösterir. |
| `/mitm-demo` | Çevrimdışı (ağa/aktif oturuma dokunmadan) sahte sunucu kimlik testini çalıştırır (`src/server/identity_demo.py`). |
| `/quit` | Sunucuyu temiz şekilde durdurur. |

### İki Bilgisayarlı Wi-Fi Sunum / Test Sırası (Adım Adım)
1. **Sunucu (PC 1):** `python src/server/main.py --config config/server.json --mode insecure` başlat; bu bilgisayarın Wi-Fi IPv4 adresini not et (Windows Firewall'da TCP `5050` açık olmalı).
2. **Wireshark Başlat (Her iki PC'de):** İstemciler **bağlanmadan önce** Wi-Fi arayüzünde `tcp port 5050` filtresiyle yakalamayı başlat. *(Geç başlatırsan el sıkışma / handshake paketleri kaçırılır!)*
3. **Güvensiz Mod Testi:** Sunucuda `/insecure` yaz → PC 2'de iki Electron penceresini (`client-b` ve `client-a`) bağla → örnek metin + örnek PDF gönder → iki bilgisayardaki yakalamaları ayrı ayrı kaydet (`server_insecure.pcapng` / `client_insecure.pcapng`).
4. **Güvenli Mod (`ml-kem-768`) + İz Sabitleme Testi:** İki PC'de **yeni Wireshark yakalaması başlat** → sunucuda `/secure ml-kem-768`, ardından `/status` yaz → ekrandaki **64 karakterlik `Ed25519 Fingerprint`** değerini iki istemcinin bağlantı ayarlarına yapıştır → yeniden bağlan → **aynı** metin + PDF'i gönder → kayıtları sakla (`server_secure_mlkem.pcapng` / `client_secure_mlkem.pcapng`).
   - *Sunucu yeniden başlatılırsa yeni kimlik üretir; `/status` ile güncel izi yeniden kopyala.*
5. **MITM Kimlik Demosu (`/mitm-demo`):** Sunucu terminalinde `/mitm-demo` yaz. Ekranda iki geçici örnek kimlikle (`A` gerçek sunucu, `B` sahte sunucu) şu 3 sonuç görünür:
   - `1. A imzası, A sabit -> KABUL` *(imza ve sabitlenmiş kimlik eşleşti)*
   - `2. B imzası, iz boş  -> KABUL` *(sahte sunucunun kendi imzası geçerli ama beklenen iz kontrol edilmedi!)*
   - `3. B imzası, A sabit -> RET` *(parmak izi eşleşmediği için sahte sunucu anında reddedildi)*

---

# BÖLÜM B — DETAYLI TEKNİK REFERANS

Bu bölüm, projedeki tüm dosyaların görevini, mesajın baştan sona nasıl paketlenip yönlendirildiğini, el sıkışma (handshake) protokolünü, framing ve AES-GCM bayt anatomisini ve tüm komutları eksiksiz teknik ayrıntısıyla içerir.

---

## B.1. Hangi Dosya Ne İş Yapıyor? (Dosya Haritası)

| Katman | Dosya | Görevi |
|---|---|---|
| **Giriş Noktası (Server)** | `src/server/main.py` & `src/server/identity_demo.py` | `config/server.json` okur, `RelayServer` başlatır, canlı `/insecure`, `/secure <alg>`, `/status`, `/mitm-demo` komutlarını ve çevrimdışı MITM demosunu çalıştırır (`--non-interactive` uyumlu). |
| **Sunucu Relay & Hub** | `src/server/relay.py` | İstemcileri kaydeder (`client-a`, `client-b`), handshake yürütür, gelen veriyi çözer/yazar/kaydeder ve alıcının anahtarıyla yeniden şifreleyip iletir. |
| **Giriş Noktası (Client CLI)** | `src/clients/client-app/main.py` | Terminal CLI sarmalayıcısı (`ClientCore` kullanır). |
| **Client Core (Soyutlanmış)** | `src/clients/client-app/application/client_core.py` | Terminal I/O'dan bağımsız `ClientCore`; `connected`, `message_received`, `file_progress`, `file_received`, `ack`, `error` event'leri üretir. |
| **Electron IPC Köprüsü (Python)** | `src/clients/client-app/client_bridge.py` & `gui-bridge/ipc_bridge.py` | stdin/stdout JSON Lines (`connect`, `send_message`, `send_file`, `run_benchmark`, `run_aes_test`, `get_status`, `disconnect`). |
| **Electron Masaüstü & Paketleme** | `desktop/electron/` (`main/python-bridge.js`, `shared/ipc-contract.js`, `renderer/`, `scripts/build-windows.ps1`) | Telegram benzeri UI, `shell: false` Python alt süreç yöneticisi, `sanitizeEventPayload()` gizlilik filtresi, Lab araçları ve PyInstaller + electron-builder Windows `.exe` paketleme. |
| **TCP Paketleme (Framing)** | `src/shared/protocol/framing.py` | TCP byte akışını `[4B uzunluk + JSON header + binary payload]` çerçevelerine böler ve birleştirir. |
| **Handshake Sözleşmesi** | `src/shared/protocol/handshake.py` | `register`, `server_public_key`, `key_exchange`, `key_exchange_complete` başlıkları ve wire-byte sayacı. |
| **AES-128-GCM Taşıma** | `src/shared/crypto/aes_gcm.py` | `SecureChannel`: yön baytlı 12B nonce, AAD bağlama, monotonik `seq` replay koruması ve şifreleme/çözme. |
| **Sunucu Kimlik Doğrulama** | `src/shared/crypto/identity.py` | `ServerIdentity`: Ed25519 ile sunucu hello imzalama ve SHA-256 fingerprint sabitleme (`--pinned-fingerprint`). |
| **Ortak Anahtar Değişimi** | `src/shared/crypto/key_exchange.py` | Ortak provider arayüzü (`ServerKeyExchangeProvider` / `ClientKeyExchangeProvider`), transcript hash ve `key_confirm` MAC. |
| **RSA-2048 OAEP** | `src/shared/crypto/rsa_oaep.py` | İstemcinin ürettiği 16B AES anahtarını sunucunun RSA-2048 açık anahtarıyla sarar/açar. |
| **DH-2048 (Group 14)** | `src/shared/crypto/dh_2048.py` | RFC 3526 Group 14 ephemeral DH, $2 \le y \le p-2$ & $y^q \equiv 1 \pmod p$ alt-grup kontrolü + HKDF-SHA256. |
| **ECDH (P-256)** | `src/shared/crypto/ecdh_p256.py` | NIST P-256 ephemeral ECDH, 65B uncompressed point doğrulaması + HKDF-SHA256. |
| **ML-KEM-768 (FIPS 203)** | `src/shared/crypto/ml_kem_768.py` | Kuantum dayanıklı KEM: 1184B açık anahtar + 1088B ciphertext (`cryptography==50.0.2` dahili OpenSSL 4.x `mlkem`) + HKDF-SHA256. |
| **Ölçüm & Benchmark** | `src/shared/crypto/metrics.py`, `src/shared/crypto/benchmark_runner.py`, `scripts/run_benchmarks.py` | `Stopwatch`, `KeyExchangeMetrics`, `KeyExchangeBenchmarkRunner` (`4×10` ölçüm, `results/` CSV/JSON export). |
| **Wireshark Analizi** | `scripts/analyze_wireshark_captures.py`, `docs/WIRESHARK.md`, `captures/` | `.pcapng` dosyalarındaki açık metin / şifreli çerçeve tespiti ve 4 algoritma L2–L4 tel boyutu analizi. |
| **Manuel AES (Kütüphanesiz)** | `experiments/manual_aes/mehmet_aes.py`, `yusuf_aes.py` | S-Box, GF(2⁸), ShiftRows, MixColumns, KeyExpansion ile elle yazılmış AES + NIST testleri (`MANUEL_AES_RAPORU.md`). |
| **Ayarlar & Sunucu Araçları** | `config/*.json`, `infra/`, `scripts/verify_remote_server.py` | Port/IP/chunk ayarları, isteğe bağlı Linux `systemd` servis dosyaları ve uzak sunucu smoke doğrulama aracı. |

---

## B.2. Uçtan Uca Ana Akış (Başlangıçtan Mesaj Teslimine)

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

### Adım 2 — İstemci Bağlantısı ve Kayıt (`ClientCore.connect()`)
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

#### 4 Anahtar Dağıtım Yöntemi Teknik Karşılaştırma Tablosu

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

## B.3. Paketleme (Framing) ve Şifreli Payload Anatomisi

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

## B.4. Electron / CLI Katman Ayrımı ve IPC Akışı (`ClientCore` + `client_bridge.py`)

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
| `run_aes_test` | `mehmet_aes.py` / `yusuf_aes.py` manuel AES ile `cryptography` AES çıktısını ve süresini karşılaştırır | `aes_test_result` |
| `get_status` | Bağlantı durumu, mod, algoritma ve sunucu fingerprint bilgisini döner (gizli anahtar asla dönmez) | `status` |
| `disconnect` | TCP oturumunu ve geçici anahtarları kapatır | `status` |

---

## B.5. Kısaca AES — Manuel Adımlar ve Kütüphaneli AES-GCM Farkı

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

## B.6. Hızlı Çalıştırma ve Test Komutları

### Güvensiz Mod CLI (Wireshark'ta açık okunan baseline)
```powershell
# Terminal 1 (Server — script veya modül olarak ikisi de çalışır)
python src/server/main.py --config config/server.json --mode insecure
# veya: python -m src.server.main --config config/server.json --mode insecure
# Terminal 2 (Client B)
python src/clients/client-app/main.py --config config/client-b.json --mode insecure --downloads downloads-b
# Terminal 3 (Client A)
python src/clients/client-app/main.py --config config/client-a.json --mode insecure --downloads downloads-a
```

### Güvenli Mod CLI (`rsa-oaep`, `dh-2048`, `ecdh` veya `ml-kem-768`)
```powershell
# Terminal 1 (Server)
python src/server/main.py --config config/server.json --mode secure --key-exchange ml-kem-768
# Terminal 2 (Client B)
python src/clients/client-app/main.py --config config/client-b.json --mode secure --key-exchange ml-kem-768 --downloads downloads-b
# Terminal 3 (Client A)
python src/clients/client-app/main.py --config config/client-a.json --mode secure --key-exchange ml-kem-768 --downloads downloads-a
```
*PDF göndermek için Client A terminalinde:* `/file "C:\yol\ornek.pdf"` — *Çıkış için:* `/quit`

### Electron Masaüstü Arayüzü, IPC Köprüsü & Windows EXE
```powershell
# Electron arayüzünü başlat
npm --prefix desktop/electron start

# Sadece Python IPC köprüsünü başlat (JSON Lines stdin/stdout)
python src/clients/client-app/client_bridge.py

# Windows .exe paketle (PyInstaller + electron-builder)
powershell -ExecutionPolicy Bypass -File .\desktop\electron\scripts\build-windows.ps1
```

### Benchmark, Wireshark Analizi ve Tüm Testler
```powershell
# Python tüm testler (144 test)
python -m pytest -v

# Electron tüm testler (20 test)
npm --prefix desktop/electron test

# 4x10 Benchmark çalıştır
python scripts/run_benchmarks.py --iterations 10 --output-dir results

# Wireshark .pcapng özet ve L2-L4 overhead analizi
python scripts/analyze_wireshark_captures.py
```

---

## B.7. Sunumda Hoca Sorarsa Hızlı Cevaplar

- **"IPC köprüsünde anahtar Electron tarafına geçiyor mu? Anahtar nerede duruyor?"** → Hayır, geçmiyor. Oturum anahtarı ve özel anahtarlar sadece Python sürecinin (`ClientCore` / `SecureChannel`, sunucuda `RelayServer`) RAM belleğinde tutulur ve bağlantı kapanınca silinir. Electron sadece arayüzdür; IPC'den yalnız mesaj/dosya durumu, ACK ve gizli olmayan meta veriler geçer, üstüne Electron'da `sanitizeEventPayload()` filtresi vardır.
- **"Kyber'i hangi kütüphaneyle çalıştırdınız?"** → Harici C derleyicisi gerektiren `liboqs` yerine Python `cryptography==50.0.2` paketinin OpenSSL 4.x tabanlı dahili NIST FIPS 203 `ML-KEM-768` (`cryptography.hazmat.primitives.asymmetric.mlkem`) modülünü kullandık.
- **"RSA/DH/ECDH/ML-KEM veriyi mi şifreliyor?"** → Hayır. Dört yöntem de yalnızca 16 byte'lık **AES-128 oturum anahtarını** kurmak için kullanılır; metin ve PDF parçalarının tamamı **AES-128-GCM** ile şifrelenir.
- **"Client A ile Client B aynı AES anahtarını mı kullanıyor?"** → Hayır, E2EE değildir. Client A sunucuyla $K_A$, Client B sunucuyla $K_B$ kurar. Sunucu $K_A$ ile çözer (ekrana yazar/PDF kaydeder), $K_B$ ve yeni nonce ile yeniden şifreleyip Client B'ye iletir.
- **"Hangileri kuantuma dayanıklı ve neden?"** → `rsa-oaep`, `dh-2048` ve `ecdh` çarpanlara ayırma / ayrık logaritma problemlerine dayandığı için Shor algoritmasına karşı kırılgandır. Yalnızca **ML-KEM-768 (FIPS 203)** kafes (MLWE) tabanlı olduğu için kuantum bilgisayarlara karşı dayanıklıdır.
- **"ML-KEM ciphertext bozulursa neden hata fırlatmadan farklı anahtar çıkıyor?"** → ML-KEM standardı gereği implicit rejection uygular; bozuk ciphertext farklı bir paylaşılan sır üretir. Biz bunu handshake sonundaki `key_confirm` HMAC doğrulamasıyla yakalayıp bağlantıyı hemen reddediyoruz.
- **"Neden `ClientCore` ile `client_bridge.py` ayrıldı?"** → Terminal I/O (`input`/`print`) ile ağ/kripto mantığını ayırmak için. Electron `client_bridge.py` üzerinden `stdout`'ta saf JSON Lines event'leri okur; loglar `stderr`'e gider ve `run_benchmark` aktif sohbeti bozmadan izole loopback oturumda çalışır.
- **"Wireshark'ta neden 28 byte fazla veri görünüyor?"** → AES-128-GCM her frame payload'unun başına 12 byte nonce ve sonuna 16 byte authentication tag eklediği için tam +28 byte ek yük vardır.
- **"Manuel AES çıktısı neden kütüphaneli AES-GCM çıktısıyla birebir aynı hex değil?"** → Manuel kod tek blok ECB veya PKCS#7 padding'li CBC kullanır; ağdaki kütüphaneli AES ise padding gerektirmeyen GCM modunu, 12B nonce'u ve 16B doğrulama tag'ini kullanır. Tek blok ECB modunda (ve aynı IV + PKCS#7 ile CBC'de) manuel AES çıktımız `cryptography` ve NIST FIPS-197 test vektörleriyle %100 birebir eşleşir.


---

## B.8. Sunum Öncesi 24 Soru – Kısa & Sade Cevaplar

### A. Ana Akış & Sıra
1. **Güvenli modda `A → B` `"Selam"` akışı nasıldır?**
   `A` bağlanıp kayıt olur (`register` → `registered`) → Sunucuyla kendi anahtarını (`K_A`) kurar → Mesajı `K_A` ile şifreleyip yollar → Sunucu `K_A` ile çözer, `"aldım"` (`server_received`) der → `K_B` ile yeniden şifreleyip `B`'ye yollar → `B` alıp `delivery_ack` yollar → Sunucu `A`'ya `"iletildi"` (`receiver_delivered`) bildirimi döner.
2. **`A` ve `B` aynı AES anahtarını mı kullanır? Bu E2EE mi?**
   Hayır. `A` ile sunucu `K_A`, `B` ile sunucu `K_B` kullanır. Sunucu mesajı çözüp görebildiği için **uçtan uca şifreli (E2EE) değildir**; güvenilir merkezi sunucu (`hop-by-hop`) mimarisidir. *(4 yöntem sadece bu ilk `16 B` anahtarı kurar; 11 alt anahtar AES'in kendi işidir.)*
3. **PDF hangi 3 aşamada gider, parçalar kaçar bayt, bozulmadığı nasıl anlaşılır?**
   `file_start` → `file_chunk` (**`4.096 B`** parçalar, maks. `5 MiB`) → `file_complete`. Dosyanın bütünlüğü **`SHA-256`** özetiyle doğrulanır.

### B. Kavramlar
4. **`HKDF-SHA256` ile `HMAC` (`key_confirm`) farkı nedir?**
   `HKDF-SHA256`, `DH/ECDH/ML-KEM` ortak sırrını **`16 B` AES anahtarına çevirir**. `HMAC` (`key_confirm`) ise el sıkışma sonunda *"ikimiz de aynı anahtarı bulduk mu?"* diye **teyit eder**.
5. **`AAD` nedir, açık mı gider, değiştirilirse ne olur?**
   JSON başlığındaki `sender`, `receiver`, `seq`, `message_type` gibi üst bilgilerdir. Ağda **açık** gider ama `GCM` etiketine bağlıdır; biri değiştirirse paket reddedilir.
6. **`12 B Nonce` içinde ne var, neden hep farklı olmalı?**
   `1 B` yön (`0x01` C→S, `0x02` S→C) + `3 B` rastgele tuz + `8 B` sıra no (`seq`). Aynı anahtarla tekrarlanırsa iki şifreli mesaj XOR'lanıp çözülebilir.
7. **`Ed25519` varken neden parmak izi sabitleme (`pinning`) yaptık?**
   Sahte bir sunucu (**MITM**) da kendi anahtarıyla geçerli `Ed25519` imzası atabilir. Sunucudaki `/status` parmak izini istemciye girince sahte sunucu anında reddedilir.

### C. 4 Anahtar Dağıtım Yöntemi & Benchmark
8. **4 yöntemin benchmark özeti nedir?**
   - **`RSA-2048`:** **Üretim en yavaş** (`28.70 ms`, büyük asal sayı bulma).
   - **`DH-2048`:** **Değişim en yavaş** (`56.10 ms`, 2048-bit alt grup kontrolü).
   - **`ECDH P-256`:** **En hızlı (`0.64 ms`) ve en küçük (`722 B`)**.
   - **`ML-KEM-768`:** **En büyük (`2.886 B`)**; `1.495 B` sunucu yanıtı Ethernet'in **`MSS=1460 B`** sınırını aştığı için **`1460 + 35 B`** olarak 2 TCP parçasına bölünür.
9. **Kuantum bilgisayarları neyi nasıl kırar?**
   Klasik yöntemleri (`RSA`, `DH`, `ECDH`) **`Shor`** algoritması kırar. `ML-KEM-768` **kafes (`Module-LWE`)** problemine dayanır (dayanıklıdır). `AES-128`'i etkileyen ise **`Grover`** algoritmasıdır (kırmaz, sadece kaba kuvveti hızlandırır; `AES-128` hâlâ güvenlidir).

### D. Manuel AES, Wireshark & Mimari
10. **Manuel AES'te `1–9.` tur ile `10.` tur farkı ve `+28 B` nedir?**
    `1–9.` turlar: `SubBytes → ShiftRows → MixColumns → AddRoundKey`. `10.` turda **`MixColumns` yoktur**. Ağdaki `AES-128-GCM` paketindeki `+28 B` = **`12 B` nonce + `16 B` tag**'dir (`padding` yoktur).
11. **`Frame 350` ve `Frame 351` neden farklı? Kırmızı `[TCP Retransmission]` ne?**
    Aynı `message_id` olsa da `Frame 350` (`A → Sunucu`) **`K_A`** ile, `Frame 351` (`Sunucu → B`) **`K_B`** ve yeni nonce ile şifrelidir; hex'ler tamamen farklıdır. Kırmızı yazı ise Wi-Fi gecikmesi yüzünden TCP'nin normal yeniden gönderimidir (hata/saldırı değildir).
12. **`ClientCore`, `RelayServer` ve Electron'un görevi ne? Anahtar nerede?**
    `Electron` sadece arayüzdür, **anahtar almaz**. `ClientCore` istemci Python RAM'inde, `RelayServer` sunucu Python RAM'inde anahtarları tutar ve haberleşmeyi yürütür.

### E. Protokol, Güvenlik & Tuzak Sorular
13. **TCP çerçeveleme (`framing.py`) neden lazım? `_receive_exactly()` ne yapar?**
    TCP'de paket sınırları karışır; bu yüzden her paket **`[4 B uzunluk] + [JSON başlık] + [yük]`** diye yollanır. `_receive_exactly()`, tam istenen byte sayısı gelene kadar `recv()` döngüsüyle bekleyip birleştirir.
14. **Replay ve reflection saldırısını nasıl önlüyoruz?**
    Artan **`seq`** sayacı + **`1 B` yön baytı** (`0x01` C→S, `0x02` S→C) ile. Eski veya geri yansıtılan paket reddedilir.
15. **Downgrade saldırısı nedir? Uyumsuz modda bağlanılır mı?**
    İstemci/saldırganın güvenliği gizlice düşürmeye çalışmasıdır. Sunucu `/secure ml-kem-768` modundaysa güvensiz gelen istemciyi **reddeder**.
16. **Forward Secrecy (`PFS`) nedir?**
    Her oturumda **geçici anahtar** üretmektir. Yarın sunucunun kimlik anahtarı çalınsa bile geçmişte kaydedilen trafik çözülemez (`DH`, `ECDH`, `ML-KEM` bunu sağlar).
17. **ML-KEM `implicit rejection` nedir?**
    Kapsül bozulursa `decapsulate()` **hata fırlatmaz**, rastgele farklı bir sır üretir. Biz bunu sondaki **`HMAC key_confirm`** kontrolüyle yakalayıp bağlantıyı keseriz.
18. **`server_received` ile `receiver_delivered` farkı ne?**
    İlki *"sunucu aldı"*, ikincisi *"B'nin uygulaması aldı (`delivery_ack`)"* demektir. **Okundu bilgisi değildir.**

### F. Manuel AES, IPC & Canlı Akış
19. **AES'in 4 adımı ve `GF(2^8)` nedir?**
    `SubBytes`: S-box değişimi (karmaşıklık) · `ShiftRows`: satır kaydırma (yayılım) · `MixColumns`: sütun karıştırma (`GF(2^8)` çarpımı, yayılım) · `AddRoundKey`: tur anahtarıyla XOR. `GF(2^8)` taşma olmadan byte içinde kalmayı sağlar. *(Not: `KeyExpansion`'da 4'ün katlarında `RotWord → SubWord → Rcon XOR` uygulanır.)*
20. **Manuel AES neden ağdaki `AES-GCM` ile aynı hex değil?**
    (1) Mod farklı (`ECB`/`CBC` vs `GCM`). (2) `CBC`'de `PKCS#7` padding var, `GCM`'de yok. (3) `GCM`'de `12 B` nonce + `16 B` tag eklenir.
21. **`CBC` + `PKCS#7` ile tam `16 B` veri kaç byte çıkar?**
    **`32 B`.** Belirsizlik olmasın diye tam blok olsa bile sona fazladan `16 B` dolgu bloğu eklenir.
22. **Electron ↔ Python IPC formatı nedir? `shell: false` ve `sanitizeEventPayload()` ne işe yarar?**
    `stdin`/`stdout` üzerinden satır bazlı **JSON**. `shell: false` komut enjeksiyonunu önler; `sanitizeEventPayload()` arayüze gizli alan/anahtar sızmasını filtreler.
23. **Sunucu terminal komutları neler, mod değişince ne olur?**
    `/insecure` (açık mod), `/secure <alg>` (güvenli mod), `/status` (mod/algoritma ve `64` karakter parmak izi), `/mitm-demo` (çevrimdışı kimlik doğrulama testi). Mod değişince **eski bağlantılar kapanır**, istemciler yeni ayarlarla tekrar bağlanır.
24. **Canlı sunumda Wireshark filtreleri nelerdir?**
    - **PC 1 = Sadece Sunucu, PC 2 = A + B:** PC 1 Wi-Fi arayüzünde **`tcp.port == 5050`** (`A→S` ve `S→B` alt alta). Sadece metin: `tcp.port == 5050 && frame contains "message_type" && frame contains "text"`. Sadece sunucudan çıkan: `tcp.srcport == 5050`. PC 2'de iki Wireshark penceresinde istemci portlarıyla ayır (`tcp.port == <PORT_A>` / `tcp.port == <PORT_B>`).
    - **PC 1 = Sunucu + A, PC 2 = B:** PC 1'de `Client A` için **`NPF_Loopback`** (`tcp.port == 5050`), `Sunucu ↔ B` için **Wi-Fi** (`tcp.port == 5050 && ip.addr == <ARKADAS_PC_IP>`).
