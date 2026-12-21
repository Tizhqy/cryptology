# Cryptology Security Lab — Güvenli Haberleşme Projesi

Karadeniz Teknik Üniversitesi — Of Teknoloji Fakültesi — Yazılım Mühendisliği Bölümü kriptoloji grup projesi.

| Öğrenci No | Ad Soyad | GitHub |
|---|---|---|
| 445841 | Yusuf Tan DURMUŞ | `YusufTanDURMUS` |
| 458364 | Mehmet Eren BAYRAKTAR | `Tizhqy` |
| 445851 | Ömer Eren HALİLOĞLU | Grup Üyesi |

*(Not: İlk manuel AES dalındaki `Yusuf` yazarlı 8 commit ile `YusufTanDURMUS` yazarlı tüm commit'ler Yusuf Tan DURMUŞ'a aittir.)*

---

## 1. Proje Özeti

Bu sistem; merkezi bir TCP yönlendirici sunucu (`RelayServer`) ve birbirine doğrudan bağlanmayan iki istemci (`Client A` ve `Client B`) üzerinden **metin mesajı** ve **PDF dosyası** aktarımı gerçekleştirir:

- **Çalışma Modları:**
  - `insecure`: Metin ve PDF parçaları şifrelenmeden iletilir (Wireshark açık metin temel çizgisi).
  - `secure`: İstemci ve sunucu arasında ayrı 16-baytlık oturum anahtarları ($K_A, K_B$) kurulur; tüm metin ve PDF dilimleri **AES-128-GCM** (12B yön kapsamlı nonce, kanonik AAD, replay koruması, 16B etiket ve çift kademeli ACK) ile taşınır. Sunucu veriyi gönderenin anahtarıyla çözer, konsola yazar (PDF ise `received/` altına kaydedip `SHA-256` doğrular) ve alıcının anahtarıyla yeniden şifreleyerek iletir.
- **4 Seçilebilir Anahtar Dağıtım Yöntemi** (yalnızca AES-128 oturum anahtarını kurmak için kullanılır):
  1. `rsa-oaep` — RSA-2048 OAEP (SHA-256 / MGF1-SHA256)
  2. `dh-2048` — Diffie-Hellman 2048-bit (RFC 3526 Grup 14, güvenli alt grup doğrulamalı + HKDF-SHA256)
  3. `ecdh` — Eliptik Eğri DH (NIST P-256 / `SECP256R1` + HKDF-SHA256)
  4. `ml-kem-768` — Kuantum Sonrası Kyber (NIST FIPS 203 ML-KEM-768 + HKDF-SHA256)
- **Kütüphanesiz (Manuel) AES-128:** `experiments/manual_aes/yusuf_aes.py` ve `mehmet_aes.py` içinde saf Python ile `GF(2^8)`, `S-Box`, `ShiftRows`, `MixColumns`, `AddRoundKey` ve `KeyExpansion` (10 tur, son turda `MixColumns` yok) kodlanmış ve NIST FIPS-197 vektörleriyle doğrulanmıştır.
- **Telegram Benzeri Electron Masaüstü Arayüzü:** `desktop/electron/` altında sertleştirilmiş (`contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`) masaüstü arayüzü, `shell: false` JSON Lines (`stdin`/`stdout`) Python köprüsü ve dahili **Lab Test Menüsü (4×10 Benchmark & Manuel AES)** yer alır.

---

## 2. Kurulum Adımları

Gereksinimler: **Python 3.12+** (veya 3.11+) ve masaüstü arayüzü için **Node.js LTS**.

```powershell
# 1. Python sanal ortamı ve bağımlılıklar (proje kök dizininde):
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

# 2. Electron masaüstü arayüzü bağımlılığı (yalnızca ilk kurulumda):
cd desktop/electron
npm install
cd ../..
```

---

## 3. Hangi Bilgisayarda Hangi Program Çalıştırılır?

Sistem **en az 2 bilgisayarda** (ör. *Bilgisayar 1 = Sunucu*, *Bilgisayar 2 ve/veya 3 = Client A ve Client B* — aynı Wi-Fi/LAN veya herhangi bir uzak ağda) ya da tek bilgisayarda `127.0.0.1` üzerinde 3 ayrı terminal/pencere ile çalıştırılabilir.

### A. Bilgisayar 1 — Sunucu (`RelayServer`)

Sunucu `config/server.json` varsayılanıyla `0.0.0.0:5050` portunu dinler (TCP `5050` portuna güvenlik duvarında yalnız istemci IP'leri için izin verin):

```powershell
# Güvenli mod (rsa-oaep | dh-2048 | ecdh | ml-kem-768 seçilebilir):
python src/server/main.py --config config/server.json --mode secure --key-exchange ml-kem-768

# Güvensiz mod (Wireshark açık metin karşılaştırması için):
python src/server/main.py --config config/server.json --mode insecure
```
*(Sunucu çalışırken yeniden başlatmadan `/insecure`, `/secure <alg>`, `/status`, `/mitm-demo` ve `/quit` komutlarını kullanabilirsiniz.)*

### B. Bilgisayar 2 (ve İsteğe Bağlı Bilgisayar 3) — İstemciler (`Client A` ve `Client B`)

İstemcileri ister **Telegram benzeri Electron Masaüstü Arayüzü** ile, ister **Komut Satırı (CLI)** ile çalıştırabilirsiniz:

#### Seçenek 1: Electron Masaüstü Arayüzü (Önerilen)
```powershell
cd desktop/electron
npm start
```
1. Açılan **Bağlantı Ayarları** penceresinde `Canlı Python Core` seçin, **Sunucu IP / Host** alanına Bilgisayar 1'in IP adresini (yerel testte `127.0.0.1`), **Port** `5050`, **İstemci Kimliği** `client-b`, sunucuyla aynı **Çalışma Modu** ve **Algoritmayı** seçip **Bağlan**'a tıklayın.
2. İkinci bilgisayarda (veya aynı bilgisayarda ikinci bir `npm start` penceresinde) **İstemci Kimliği** olarak `client-a` seçip bağlanın.
3. Mesaj yazıp gönderin, ataş (`📎`) butonuyla `.pdf` dosyası seçip gönderin veya sağ üstteki **Lab Testleri** butonundan canlı `4×10` benchmark ve NIST FIPS-197 manuel AES testini çalıştırın. *(Sunucu olmadan arayüzü test etmek için `npm run dev` ile Mock Simülatör modunu açabilirsiniz.)*

#### Seçenek 2: Python CLI İstemcisi
`config/client-a.json` ve `config/client-b.json` içindeki `"server_host"` adresini sunucu IP'si yapın:
```powershell
# Client B:
python src/clients/client-app/main.py --config config/client-b.json --mode secure --key-exchange ml-kem-768 --downloads downloads-b

# Client A:
python src/clients/client-app/main.py --config config/client-a.json --mode secure --key-exchange ml-kem-768 --downloads downloads-a
```
Metin yazıp `Enter`'a basın, PDF göndermek için `/file "C:\yol\ornek.pdf"`, çıkmak için `/quit` yazın.

---

### C. Aynı Wi-Fi ağında sunum

Birinci bilgisayarda sunucuyu etkileşimli başlatın. İkinci bilgisayarda iki Electron penceresi açın ve sunucunun o anki Wi-Fi IPv4 adresini kullanın. İstemcilerin birbirine erişimini engelleyen misafir ağı yerine cihazlar arası iletişime izin veren bir ağ seçin.

1. İki bilgisayarda da bağlantı kurulmadan önce Wireshark’ta Wi-Fi arayüzünü seçin. Yakalama filtresi olarak `tcp port 5050` girin.
2. Sunucu terminalinde `/insecure` yazın. İki istemciyi güvensiz modda bağlayıp yalnızca örnek metin ve örnek PDF gönderin. Her iki kaydı da kaydedin.
3. Yeni yakalamaları başlatın. Sunucuda `/secure ml-kem-768` ve ardından `/status` yazın. Mod geçişi eski bağlantıları kapatır. İki istemcinin de modunu ve yöntemini güncelleyin. Sunucu ekranındaki 64 karakterlik parmak izini iki istemcinin ayarlarına girip yeniden bağlanın. Aynı aktarımı tekrarlayın.
4. Her iki makinede kayıtları ayrı adlarla saklayın. Örnek adlar `wifi_insecure_server.pcapng`, `wifi_insecure_client.pcapng`, `wifi_mlkem_server.pcapng` ve `wifi_mlkem_client.pcapng`. Her mod için **Follow → TCP Stream** görüntüsü alın.
5. Sunucu terminalinde `/mitm-demo` yazın. Çevrimdışı deneyde iki örnek sunucu kimliği kullanılır. İmzası geçerli ikinci kimlik, parmak izi alanı boşken imza kontrolünü geçer. Beklenen kimliğin izi sabitlendiğinde aynı kimlik reddedilir. Demo ağ trafiğini ve açık oturumları değiştirmez.

Sunucu yeniden başlatılınca yeni bir kimlik üretir. Bu durumda izi doğrudan sunucu ekranından yeniden doğrulayın. `/status` çıktısındaki tam değeri kullanın. Demodaki kısa izler yalnızca gösterim içindir.

## 4. Testler, Benchmark ve Yardımcı Araçlar

```powershell
# Tüm Python birim, entegrasyon, güvenlik, manuel AES ve benchmark testleri:
python -m pytest -v

# Electron birim, kontrat ve canlı Python core smoke testleri:
npm --prefix desktop/electron test

# 4 Algoritma x 10 bağımsız el sıkışma benchmark'ı (results/ CSV & JSON üretir):
python scripts/run_benchmarks.py --iterations 10 --output-dir results

# Uzak sunucu iki istemcili metin + PDF SHA-256 doğrulama testi:
python scripts/verify_remote_server.py --host 127.0.0.1 --port 5050 --mode secure --key-exchange ml-kem-768

# Wireshark .pcapng paket ve 4 yöntem el sıkışma boyutu analizi:
python scripts/analyze_wireshark_captures.py
```

---

## 5. Belgelendirme Haritası

- **Teknik Rapor (Markdown taslağı):** [docs/report/TEKNIK_RAPOR.md](docs/report/TEKNIK_RAPOR.md)
- **Manuel AES Matematiksel Raporu:** [experiments/manual_aes/MANUEL_AES_RAPORU.md](experiments/manual_aes/MANUEL_AES_RAPORU.md)
- **Protokol ve Kripto Sözleşmesi:** [docs/PROTOCOL.md](docs/PROTOCOL.md) & [docs/IPC_CONTRACT.md](docs/IPC_CONTRACT.md)
- **Benchmark Metodolojisi ve Sonuçlar:** [docs/BENCHMARK.md](docs/BENCHMARK.md) & `results/`
- **Wireshark Yakalama Rehberi:** [docs/WIRESHARK.md](docs/WIRESHARK.md) & `captures/`
- **Kurulum ve Sunum Rehberleri:** [docs/SETUP_WINDOWS.md](docs/SETUP_WINDOWS.md) & [docs/CHEAT_SHEET.md](docs/CHEAT_SHEET.md)
- **Etik Kullanım ve Güvenlik Politikası:** [SECURITY.md](SECURITY.md)
