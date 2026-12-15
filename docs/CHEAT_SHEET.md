# Kriptoloji Projesi — Sade Anlatım ve Savunma Cheat Sheet

Bu doküman, projeye 5 dakika göz atıp **"bu sistem ne yapıyor, kavramlar ne demek, mesajı yazınca arkada ne oluyor, anahtarlar nerede duruyor?"** sorularını teknik jargona boğulmadan hemen hatırlaman için hazırlanmıştır.

---

## 1. İki Dakikada Büyük Resim (Sistem Ne Yapıyor?)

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

## 2. Unutulan Kavramlar Sözlüğü (Düz Türkçe)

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
| **ML-KEM-768 (Kyber) & Kuantum** | Klasik yöntemler (`RSA`, `DH`, `ECDH`) ileride güçlü kuantum bilgisayarlarda **Shor algoritmasıyla** kırılabilir. `ML-KEM-768` (NIST FIPS 203) kafes matematiğine (*MLWE*) dayandığı için kuantuma dayanıklıdır. Bizde Python `cryptography==50.0.2` içindeki dahili OpenSSL 4.x desteğiyle çalışır (`liboqs` gerekmez). |

---

## 3. Mesajı Yazıp Enter'a Basınca Arkada Neler Oluyor?

### Senaryo A — Güvensiz Mod (`insecure`)
1. Client A ekranında (Electron) `"Merhaba"` yazıp Enter'a basarsın.
2. Electron bunu **IPC** (`stdin` JSON satırı) ile kendi bilgisayarındaki Python sürecine (`client_bridge.py` → `ClientCore`) iletir.
3. Python şifreleme **yapmaz**; sadece `framing.py` ile `[4B uzunluk + JSON başlık + "Merhaba" baytları]` şeklinde paketler ve TCP :5050'den sunucuya yollar.
   - *Bu anda Wireshark baksa `"Merhaba"` kelimesini (PDF ise `%PDF-1.4` içeriğini) direkt okur.*
4. Sunucu paketi alır, konsola düz metin olarak yazar, Client A'ya **"sunucu aldı" (`server_received`)** ACK'si döner ve paketi aynen Client B'ye yollar.
5. Client B'nin Python süreci paketi alır, IPC (`stdout` JSON satırı) ile Electron ekranına verir; ayrıca sunucu üzerinden Client A'ya **"alıcıya ulaştı" (`receiver_delivered`)** ACK'si gider.

### Senaryo B — Güvenli Mod (`secure`)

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

## 4. Anahtarlar Nerede Duruyor? Electron Tarafına Geçiyor mu?

Savunmada en kritik sorulardan biri budur; cevabı çok net:

> **Hayır! Gerçek oturum anahtarları (AES-128) ve özel (private) anahtarlar Electron tarafına ASLA geçmez.**

| Bileşen | Anahtarlar Burada mı? | Detay |
|---|---|---|
| **Client Python (`ClientCore` / `SecureChannel`)** | **EVET — Sadece RAM'de** | 16B `session_key` (`K_A` veya `K_B`) ve geçici el sıkışma özel anahtarları sadece Python sürecinin RAM belleğinde durur. Diske yazılmaz; bağlantı kapanınca (`disconnect` / `close()`) `None` yapılarak bellekten temizlenir. |
| **Sunucu Python (`RelayServer`)** | **EVET — Sadece RAM'de** | Sunucu kendi Ed25519 kimlik anahtarını ve her bağlı istemcinin oturum anahtarını (`_session_keys["client-a"] = K_A`, `_session_keys["client-b"] = K_B`) RAM'de tutar; istemci çıkınca siler. |
| **Electron Arayüzü (Main / Preload / Renderer)** | **HAYIR — Asla geçmez** | IPC'den sadece mesaj metni, dosya ilerlemesi/SHA-256, ACK, benchmark metrikleri ve gizli olmayan durum bilgisi (`mode`, `algorithm`, `server_fingerprint`, `session_established: true/false`) geçer. |

**Ek güvenlik katmanları (savunmada artı puan):**
1. **Python (`ipc_bridge.py`):** Zaten hiçbir anahtar alanını `stdout`'a basmaz.
2. **Electron (`ipc-contract.js` → `sanitizeEventPayload()`):** Savunma derinliği olarak `session_key`, `private_key`, `shared_secret`, `aes_key`, `decapsulation_key` gibi alanları ve PEM private key metinlerini arayüze geçmeden otomatik temizler.
3. **Electron pencere izolasyonu:** `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true` ve Python süreci `shell: false` ile başlatılır.
4. **Tek ince istisna (bilmekte fayda var):** Arayüzdeki eğitim amaçlı **"Manuel AES Testi" (`run_aes_test`)** penceresinde kullanıcının test için girdiği herkese açık NIST vektörü (`000102030405060708090a0b0c0d0e0f`) Electron → Python yönünde test girdisi olarak gider; bunun canlı sohbetin gerçek oturum anahtarıyla hiçbir ilgisi yoktur.

---

## 5. Dört Anahtar Dağıtım Yöntemi & Benchmark Özeti

Hepsi sonunda aynı **16 baytlık AES-128 oturum anahtarını** kurar; farkları hız, paket boyutu, ileri gizlilik ve kuantum dayanıklılığıdır.

*Gerçek ölçümlerimiz (`4 yöntem × 10 bağımsız el sıkışma = 40 deneme, 0 hata`, `results/benchmark_summary.csv` — yerel TCP RTT dahil):*

| Yöntem | Nasıl Anlaşıyorlar? | Toplam Keygen (`ms`) | Değişim + RTT (`ms`) | Uygulama Frame (`B`) | Wireshark L2–L4 (`B`) | PFS | Kuantum Dayanıklı? |
|---|---|---|---|---|---|---|---|
| **RSA-2048 OAEP** | Client 16B AES anahtarı üretir, sunucunun RSA açık anahtarıyla sarıp yollar | `28.70` *(en yavaş)* | `1.51` | `1313` | `1637` | Hayır | Hayır (Shor) |
| **DH-2048 (G14)** | İki taraf 256B açık değer paylaşır, alt-grup kontrolü + HKDF ile AES türetir | `0.55` | `56.10` *(en yavaş)* | `1115` | `1439` | Evet | Hayır (Shor) |
| **ECDH (P-256)** | İki taraf 65B eliptik eğri noktası paylaşır + HKDF ile AES türetir | **`0.08`** *(en hızlı)* | **`0.64`** *(en hızlı)* | **`722`** *(en küçük)* | **`1046`** | Evet | Hayır (Shor) |
| **ML-KEM-768 (Kyber)** | Sunucu 1184B açık anahtar yollar, client kapsüller (1088B ciphertext) + HKDF | `1.00` | `1.39` *(RSA'dan hızlı!)* | `2886` *(en büyük)* | `3264` | Evet | **Evet (FIPS 203)** |

**Tablodan akılda kalacak 4 tek cümle:**
- **RSA-2048:** Sunucu tarafında iki büyük asal sayı üretmek pahalı olduğu için **keygen en yavaş (`~28.7 ms`)**.
- **DH-2048:** İki taraf da küçük alt-grup saldırısına karşı $y^q \equiv 1 \pmod p$ doğrulaması yaptığı için **değişim süresi en uzun (`~56.1 ms`)**.
- **ECDH P-256:** Klasik yöntemlerin yıldızı — **en hızlı ve en az veri harcayan (`722 B`)**.
- **ML-KEM-768 (Kyber):** Kuantuma dayanıklı tek yöntem; şaşırtıcı şekilde **RSA'dan bile hızlı (`1.39 ms`)**, tek bedeli büyük anahtar/ciphertext yüzünden **~2.9 KB paket boyutu** (1508 B'lik ilk paket Ethernet `MSS=1460 B` sınırını aştığı için 2 TCP segmentine bölünür).

---

## 6. Manuel AES-128 vs Canlı Ağdaki AES-128-GCM

- **Manuel AES (`experiments/manual_aes/mehmet_aes.py`, `yusuf_aes.py`):** Hiç kripto kütüphanesi kullanmadan saf Python ile FIPS-197'ye göre yazdık. 16 baytlık (4×4 matris) blokta 10 tur döner:
  - `KeyExpansion` → `Round 0: AddRoundKey` → `Round 1..9: SubBytes → ShiftRows → MixColumns → AddRoundKey` → `Round 10 (Son Tur): SubBytes → ShiftRows → AddRoundKey` (**son turda `MixColumns` yok!**).
  - NIST standart test vektöründe (`001122...ff` / `000102...0f` → `69c4e0d86a7b0430d8cdb78070b4c55a`) `cryptography` kütüphanesiyle **%100 birebir aynı** sonucu verir.
- **Neden canlı ağda manuel AES değil `cryptography` AES-128-GCM kullandık?**
  - Manuel Python kodu eğitim/doğrulama içindir; CBC/ECB modunda **padding (PKCS#7)** ister, bütünlük koruması yoktur ve yan-kanal (timing) saldırısına açıktır.
  - Ağdaki **`AES-128-GCM`** donanım hızlandırmalı (AES-NI), **padding gerektirmez**, 12B nonce + 16B doğrulama etiketi (tag) ile verinin değiştirilmesini engeller.

---

## 7. Kısa Dosya Haritası & Hızlı Komutlar

| Ne Arıyorsun? | Nerede? |
|---|---|
| Sunucu kodu (Hub & Relay) | `src/server/main.py`, `src/server/relay.py` |
| İstemci çekirdeği & IPC köprüsü | `src/clients/client-app/application/client_core.py`, `gui-bridge/ipc_bridge.py`, `client_bridge.py` |
| TCP Framing & Handshake kuralları | `src/shared/protocol/framing.py`, `src/shared/protocol/handshake.py` |
| AES-GCM, Ed25519 ve 4 anahtar yöntemi | `src/shared/crypto/` (`aes_gcm.py`, `identity.py`, `rsa_oaep.py`, `dh_2048.py`, `ecdh_p256.py`, `ml_kem_768.py`) |
| Electron masaüstü uygulaması & Windows EXE | `desktop/electron/` (`main/python-bridge.js`, `shared/ipc-contract.js`, `renderer/`, `scripts/build-windows.ps1`) |
| Manuel AES (kütüphanesiz) | `experiments/manual_aes/mehmet_aes.py`, `yusuf_aes.py`, `MANUEL_AES_RAPORU.md` |
| Benchmark & Wireshark analiz scriptleri | `scripts/run_benchmarks.py`, `scripts/analyze_wireshark_captures.py`, `results/` |
| AWS EC2 kurulum ve Wireshark rehberi | `infra/deploy.sh`, `docs/SETUP_AWS.md`, `docs/WIRESHARK.md`, `docs/YAPILACAKLAR_REHBERI.md` |
| Teknik rapor | `docs/report/TEKNIK_RAPOR.md` |

### Sık Kullanılan Komutlar
```powershell
# Python testleri (140 test)
python -m pytest -v

# Electron testleri (20 test)
npm --prefix desktop/electron test

# Electron masaüstü arayüzünü aç
npm --prefix desktop/electron start

# Sunucuyu lokalde güvenli modda başlat (rsa-oaep | dh-2048 | ecdh | ml-kem-768)
python src/server/main.py --config config/server.json --mode secure --key-exchange ml-kem-768

# 4x10 Benchmark çalıştır
python scripts/run_benchmarks.py --iterations 10 --output-dir results

# Wireshark .pcapng dosyalarını özetle
python scripts/analyze_wireshark_captures.py

# Windows .exe paketle
powershell -ExecutionPolicy Bypass -File .\desktop\electron\scripts\build-windows.ps1
```

---

## 8. Savunmada Hoca Sorarsa — Kısa Net Cevaplar

- **"IPC köprüsünde anahtar Electron tarafına geçiyor mu? Anahtar nerede duruyor?"**
  → Hayır, geçmiyor. Oturum anahtarı ve özel anahtarlar sadece Python sürecinin RAM'inde (`ClientCore` / `SecureChannel`, sunucuda `RelayServer`) duruyor ve bağlantı kapanınca siliniyor. Electron sadece arayüz; köprüden yalnızca mesaj/dosya durumu, ACK ve bağlantı meta verisi geçiyor, ayrıca Electron tarafında `sanitizeEventPayload()` filtresi var.
- **"Kyber'i hangi kütüphaneyle çalıştırdınız?"**
  → Harici C derleyicisi gerektiren `liboqs` yerine Python `cryptography==50.0.2` paketinin OpenSSL 4.x tabanlı dahili NIST FIPS 203 `ML-KEM-768` (`mlkem`) modülünü kullandık.
- **"RSA / DH / ECDH / ML-KEM mesajları mı şifreliyor?"**
  → Hayır, hibrit şifreleme kullanıyoruz. Dört yöntem de yalnızca 16 baytlık **AES-128 oturum anahtarını** kurmak için çalışıyor; metin ve PDF parçalarının hepsi AES-128-GCM ile şifreleniyor.
- **"Client A ile Client B aynı anahtarı mı kullanıyor?"**
  → Hayır, uçtan uca (E2EE) değil. Client A sunucuyla $K_A$, Client B sunucuyla $K_B$ kurar. Sunucu $K_A$ ile çözer (konsola basar/PDF'i kaydeder), $K_B$ ve yeni nonce ile yeniden şifreleyip Client B'ye iletir.
- **"Wireshark'ta güvenli modda şifreli paketin 28 bayt büyük çıkmasının sebebi ne?"**
  → AES-128-GCM her pakete başta 12 bayt nonce ve sonda 16 bayt bütünlük doğrulama etiketi (tag) ekler: `12 + 16 = 28 bayt`.
- **"Yolda biri şifreli paketi değiştirse veya eski paketi tekrar yollasa ne olur?"**
  → 1 bit bile değişirse 16B GCM Tag doğrulaması hata verir (`InvalidTag`). Eski paket tekrar yollanırsa `seq <= son_sayaç` kontrolünden yakalanıp reddedilir.
- **"Manuel AES çıktısı neden ağdaki AES-GCM çıktısıyla birebir aynı değil?"**
  → Manuel AES tek blok ECB veya PKCS#7 padding'li CBC kullanır; ağdaki AES-128-GCM ise padding yapmayan CTR tabanlı akış + 12B nonce + 16B tag kullanır. Aynı modda (tek blok ECB veya aynı IV'li CBC) manuel AES çıktımız kütüphane ve NIST vektörüyle %100 aynıdır.
