# Cryptology — 2. Hafta Uygulama, Merge, AWS, Windows ve Wireshark Rehberi

Bu rehber; iki ekip üyesinin 2. hafta planlarını ([Cryptology_Senin_Planin.md](file:///home/tizhqy/Downloads/Cryptology_Senin_Planin.md) ve [Cryptology_Arkadasinin_Plani.md](file:///home/tizhqy/Downloads/Cryptology_Arkadasinin_Plani.md)) temel alarak Linux'tan Windows'a geçişten başlayıp Git merge, sıfırdan AWS EC2 kurulumu, IP yapılandırması, canlı testler, Wireshark paket yakalama, Windows `.exe` paketleme ve final rapor teslimine kadar tüm adımları **sıfır ön bilgi varsayarak** anlatır.

---

## Bölüm 1 — Git İş Akışı: Push, Merge ve Linux → Windows Geçişi

### 1.1 Linux'tan Çıkmadan Önce (Şu An Bulunduğun Makine)
Şu an `feature/electron-week2-tools` dalındasın ve yalnızca `desktop/electron/` (ve bu rehber `docs/YAPILACAKLAR_REHBERI.md`) üzerinde değişiklik yaptın. Windows'a geçmeden önce bu dalı GitHub'a gönder:

```bash
git push -u origin feature/electron-week2-tools
```

### 1.2 Arkadaşının Dalı Geldiğinde `master` Üzerinde Çakışmasız Merge Sırası
Arkadaşın da `master` (`225f184`) üzerinden açtığı kendi 2. hafta dalını (ör. `feature/crypto-week2-benchmark-security`) push ettiğinde, iki dal farklı klasörlere dokunduğu için temiz şekilde merge edilebilir:

```powershell
# 1. Tüm uzak dalları çek
git fetch --all --prune

# 2. Ana dala geç ve güncel olduğundan emin ol
git checkout master
git pull --ff-only origin master

# 3. Önce Electron 2. hafta dalını merge et
git merge --no-ff origin/feature/electron-week2-tools

# 4. Arkadaşının 2. hafta dalını merge et (örnek dal adı)
git merge --no-ff origin/<ARKADASIN_BRANCH_ADI>

# 5. Birleşmiş master'da tüm testleri çalıştır
python -m pytest -v
npm --prefix desktop/electron test

# 6. Testler yeşilse master'ı push et
git push origin master
```

> **Not:** GitHub üzerinde PR açarak review yapıp merge etmek de aynı sonucu verir; önce birini, sonra diğerini `master`'a merge edip localde `git pull --ff-only origin master` çekebilirsin.

### 1.3 Windows Ortam Kurulumu (İlk Kez Geçerken)
Windows makinede **Python 3.12**, **Git for Windows**, **Node.js LTS (v22)** ve **Wireshark + Npcap** kurulu olmalıdır.
- **Wireshark/Npcap kurulumu sırasında** eğer ileride yerel (`127.0.0.1`) test de yapacaksan Npcap kurulum kutusunda **"Support loopback traffic capture"** seçeneğini işaretle.

PowerShell'i proje klasöründe açıp bağımlılıkları kur:

```powershell
git clone https://github.com/Tizhqy/cryptology.git
cd cryptology
git checkout master
git pull --ff-only origin master

# Python 3.12 sanal ortamı ve bağımlılıklar
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

# Electron bağımlılıkları
npm --prefix desktop/electron install

# Doğrulama testleri
python -m pytest -v
npm --prefix desktop/electron test
```

---

## Bölüm 2 — İki Plana Göre Kalan İş Bölümü (Sen vs Arkadaşın)

### Şu Ana Kadar Tamamlananlar (1. Hafta + 2. Hafta Kodları)
- **Çekirdek Kripto & Protokol (Hafta 1):** 4 anahtar değişimi yöntemi (`rsa-oaep`, `dh-2048`, `ecdh`, `ml-kem-768`), Ed25519 sunucu kimlik doğrulaması, `SecureChannel` AES-128-GCM, çift ACK (`server_received` + `receiver_delivered`), `ClientCore` ve JSON Lines `client_bridge.py` (`master` `225f184` üzerinde birleşti).
- **Electron Masaüstü Arayüzü (Hafta 1 + Hafta 2):** Telegram benzeri arayüz, canlı Python IPC köprüsü, Benchmark modalı (`Ctrl+Shift+B`) ve CSV/JSON export, Olay İnceleyici (`Ctrl+Shift+I`) ve log export (`Ctrl+Shift+L`), Manuel AES testi (`Ctrl+Shift+A`), TCP Bağlantı testi (`Ctrl+Shift+T`), hızlı Reconnect (`Ctrl+Shift+R`), PDF gönderme (`Ctrl+O`) ve Windows paketleme betiği (`feature/electron-week2-tools` üzerinde).

### Kalan Gün 11–14 Görev Tablosu

| Alan | Senin Görevlerin ([Cryptology_Senin_Planin.md](file:///home/tizhqy/Downloads/Cryptology_Senin_Planin.md)) | Arkadaşının Görevleri ([Cryptology_Arkadasinin_Plani.md](file:///home/tizhqy/Downloads/Cryptology_Arkadasinin_Plani.md)) |
|---|---|---|
| **Gün 8–10 (Kripto / UI)** | Electron Week 2 araçları (tamamlandı; Windows'ta canlı test edilecek) | 4×10 bağımsız handshake benchmark koşusu (`results/benchmark_raw.csv`, `benchmark_summary.csv`, `benchmark_summary.json`), güvenlik testleri (yanlış key/tag, replay, eksik chunk, kopma, downgrade, ACK) |
| **Gün 11** | Windows `.exe` paketleme (`build-windows.ps1`) + temiz Windows makinede test; AWS son deployment | Manuel AES doğrulama (NIST vektörü + kütüphane karşılaştırması) ve çıkan kripto hatalarını düzeltme |
| **Gün 12** | İstemci (Windows) ve sunucu (AWS) Wireshark `.pcapng` kayıtlarını alma (`captures/`), ekran görüntüleri | Wireshark üzerinden 4 algoritmanın handshake boyutu ve şifreli/şifresiz payload kripto analizi |
| **Gün 13** | `README.md`, `docs/SETUP_AWS.md`, `docs/SETUP_WINDOWS.md`, `docs/WIRESHARK.md` son kontrolü; **Rapor 1–2 ve 6–7. bölümler** | `docs/BENCHMARK.md`, `docs/PROTOCOL.md` güncellemesi; **Rapor 3–5. bölümler** (güvenli akış, yöntemler, benchmark, kuantum dayanıklılığı, manuel AES) |
| **Gün 14 (Ortak)** | İki fiziksel istemci + AWS sunucu final canlı testi (2 mod, 4 algoritma, metin + PDF + SHA-256), `git shortlog` özeti, 6–10 sayfa PDF rapor birleştirme, sunum provası ve AWS durdurma/silme | Aynı ortak final testi, teknik sunum provası ve ölçüm açıklamaları |

---

## Bölüm 3 — Sıfırdan Adım Adım AWS EC2 Kurulumu (0 AWS Bilgisi Varsayarak)

Sunucumuz (`src/server/main.py`) varsayılan olarak **`0.0.0.0:5050`** üzerinde TCP dinler (`config/server.json`). AWS üzerinde tek bir Ubuntu 24.04 sanal sunucusu açıp bu kodu çalıştıracağız.

### 3.1 Public IP Adreslerini Öğrenme (`/32` Güvenlik Kuralları İçin)
Güvenlik kurallarında portları tüm dünyaya (`0.0.0.0/0`) açmayacağız. Sadece **senin** ve **arkadaşının** ev/okul internetinin public IP adresine izin vereceğiz.

Hem kendi Windows PowerShell'inde hem arkadaşının PowerShell'inde şu komutu çalıştırın:

```powershell
(Invoke-RestMethod -Uri "https://api.ipify.org").Trim()
```

Örneğin senin IP'n `85.105.12.34` çıktıysa Security Group kuralına `85.105.12.34/32` yazılır (`/32` = sadece o tek IP).
> **Önemli:** Ev modemi yeniden başlarsa veya başka ağa geçersen public IP değişir. Bağlanamazsan ilk iş bu komutu tekrar çalıştırıp AWS Security Group'taki `/32` kuralını güncelle.

### 3.2 AWS Bütçe Alarmı Kurma (Ücret Sürprizi Olmaması İçin)
1. [AWS Console](https://console.aws.amazon.com/) hesabına giriş yap.
2. Sağ üstten veya arama çubuğundan **Billing and Cost Management** → sol menüden **Budgets** → **Create budget** seç.
3. Önce **Zero spend budget** (Ücretsiz katman dışına ilk `$0.01` çıkışta mail atar) oluştur ve kendi e-posta adresini ekle.
4. İstersen ek olarak **Monthly cost budget** (`$3.00`, `%50 / %80 / %100` uyarıları) oluştur.
5. **Kritik Uyarı:** Bütçe alarmı yalnızca e-posta gönderir; **EC2 makinesini otomatik kapatmaz**. İşin bitince sunucuyu kendin durdurmalısın.

### 3.3 EC2 Sunucusunu (Instance) Oluşturma
1. AWS Console sağ üst köşeden bölgeyi (Region) **Europe (Frankfurt) `eu-central-1`** seç (Türkiye'ye en düşük gecikme).
2. Arama çubuğuna **EC2** yaz → **Instances** → turuncu **Launch instances** butonuna tıkla.
3. Alanları şu şekilde doldur:
   - **Name:** `cryptology-relay`
   - **Application and OS Images (AMI):** **Ubuntu** → **Ubuntu Server 24.04 LTS (HVM), SSD Volume Type (`64-bit x86`)**
   - **Instance type:** **`t3.micro`** (hesabında Free Tier `t2.micro` ise onu da seçebilirsin)
   - **Key pair (login):** **Create new key pair** tıkla:
     - Key pair name: `cryptology-key`
     - Key pair type: `ED25519` (veya `RSA`)
     - Private key file format: `.pem`
     - İnen `cryptology-key.pem` dosyasını `C:\Users\<KULLANICI_ADIN>\.ssh\cryptology-key.pem` konumuna taşı (**asla GitHub reposuna kopyalama!**).
   - **Network settings** bölümünde sağdaki **Edit** butonuna tıkla:
     - **Auto-assign public IP:** **Enable**
     - **Firewall (security groups):** **Create security group**, adı `cryptology-sg`
     - **Inbound Security Group Rules** (her satırda `Source type: Custom` seç):
       1. Type: `SSH` | Port: `22` | Source: `<SENIN_IP>/32` *(Açıklama: Admin SSH ve scp)*
       2. Type: `Custom TCP` | Port range: `5050` | Source: `<SENIN_IP>/32` *(Açıklama: Client A/B)*
       3. Type: `Custom TCP` | Port range: `5050` | Source: `<ARKADASIN_IP>/32` *(Açıklama: Client B/A)*
   - **Configure storage:** `10` GiB **`gp3`**
4. Sağ alttan **Launch instance** butonuna bas.

### 3.4 Sunucunun Public IP Adresini (`SERVER_IP`) Bulma
1. **EC2 → Instances** sayfasına git.
2. `cryptology-relay` satırının **Instance state** değerinin `Running` ve **Status check** değerinin `2/2 checks passed` olmasını bekle (~1 dakika).
3. Satırı seçip alttaki sekmeden **`Public IPv4 address`** değerini kopyala (örnek: `18.194.25.101`). Bundan sonra buna `SERVER_IP` diyeceğiz.
> **Not:** Makineyi **Stop** edip tekrar **Start** ettiğinde AWS yeni bir `Public IPv4` atar; her açılışta yeni IP'yi kontrol et.

### 3.5 Windows PowerShell'den SSH ile Sunucuya Bağlanma
Windows, `.pem` anahtarı herkese açıksa SSH bağlantısını reddeder. İlk seferde izinleri sadece kendi kullanıcına kilitle:

```powershell
mkdir "$HOME\.ssh" -Force
# Eğer henüz taşımadıysan indirilen anahtarı taşı:
# Move-Item "$HOME\Downloads\cryptology-key.pem" "$HOME\.ssh\cryptology-key.pem"

icacls "$HOME\.ssh\cryptology-key.pem" /inheritance:r
icacls "$HOME\.ssh\cryptology-key.pem" /grant:r "$($env:USERNAME):(R)"

# Şimdi sunucuya bağlan (SERVER_IP yerine kendi IP'ni yaz):
ssh -i "$HOME\.ssh\cryptology-key.pem" ubuntu@SERVER_IP
```
İlk soruda `yes` yazıp Enter'a bas. Terminalin `ubuntu@ip-...:~$` olarak değiştiyse AWS sunucusunun içindesin.

### 3.6 Sunucuya Projeyi Kurma ve Servisi Başlatma (`infra/deploy.sh`)
AWS Ubuntu terminalinde aşağıdaki komutları sırayla çalıştır:

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip git tshark tcpdump

sudo mkdir -p /opt/cryptology
sudo chown ubuntu:ubuntu /opt/cryptology

git clone https://github.com/Tizhqy/cryptology.git /opt/cryptology
cd /opt/cryptology

# infra/deploy.sh: .venv oluşturur, requirements.txt kurar, systemd servisini başlatır
bash infra/deploy.sh
```

Servisin ayakta olduğunu ve `5050` portunu dinlediğini doğrula:

```bash
sudo systemctl status cryptology
ss -lntp | grep ':5050'
sudo journalctl -u cryptology -n 30 --no-pager
```

`journalctl` çıktısında şu satırları görmelisin:
- `Server Identity Fingerprint (SHA-256): <64-hex>` *(İstersen bu parmak izini Electron arayüzüne yapıştırıp strict pinning yapabilirsin)*
- `Server listening on 0.0.0.0:5050 (mode=secure)`

### 3.7 Windows'tan Sunucuya Erişimi Doğrulama
**Kendi Windows bilgisayarında** (ve arkadaşının bilgisayarında) yeni bir PowerShell açıp test et:

```powershell
Test-NetConnection -ComputerName SERVER_IP -Port 5050
```
Çıktıda **`TcpTestSucceeded : True`** görüyorsan AWS Security Group ve sunucu dinleyicisi hazırdır. `False` ise:
1. Sunucuda `ss -lntp | grep ':5050'` çalışıyor mu kontrol et.
2. Kendi güncel public IP'nin (`/32`) AWS Security Group inbound listesinde olup olmadığını kontrol et.

### 3.8 Sunucuda Mod ve Algoritma Değiştirme (5 Senaryo İçin)
`infra/cryptology.service` ayarları `/etc/default/cryptology` dosyasından okur. İstemciler bağlanmadan önce sunucu hangi modda/algoritmada çalışacaksa AWS terminalinden şu şekilde değiştirip yeniden başlat:

- **1) Güvensiz (Plaintext Baseline) modu:**
  ```bash
  sudo tee /etc/default/cryptology >/dev/null <<'EOF'
  CRYPTOLOGY_MODE=insecure
  CRYPTOLOGY_KEY_EXCHANGE=rsa-oaep
  EOF
  sudo systemctl restart cryptology && sudo journalctl -u cryptology -n 15 --no-pager
  ```
- **2) Güvenli — `rsa-oaep`:**
  ```bash
  sudo tee /etc/default/cryptology >/dev/null <<'EOF'
  CRYPTOLOGY_MODE=secure
  CRYPTOLOGY_KEY_EXCHANGE=rsa-oaep
  EOF
  sudo systemctl restart cryptology && sudo journalctl -u cryptology -n 15 --no-pager
  ```
- **3) Güvenli — `dh-2048`:**
  ```bash
  sudo tee /etc/default/cryptology >/dev/null <<'EOF'
  CRYPTOLOGY_MODE=secure
  CRYPTOLOGY_KEY_EXCHANGE=dh-2048
  EOF
  sudo systemctl restart cryptology && sudo journalctl -u cryptology -n 15 --no-pager
  ```
- **4) Güvenli — `ecdh`:**
  ```bash
  sudo tee /etc/default/cryptology >/dev/null <<'EOF'
  CRYPTOLOGY_MODE=secure
  CRYPTOLOGY_KEY_EXCHANGE=ecdh
  EOF
  sudo systemctl restart cryptology && sudo journalctl -u cryptology -n 15 --no-pager
  ```
- **5) Güvenli — `ml-kem-768` (FIPS 203 Post-Quantum):**
  ```bash
  sudo tee /etc/default/cryptology >/dev/null <<'EOF'
  CRYPTOLOGY_MODE=secure
  CRYPTOLOGY_KEY_EXCHANGE=ml-kem-768
  EOF
  sudo systemctl restart cryptology && sudo journalctl -u cryptology -n 15 --no-pager
  ```

Canlı logları izlemek için:
```bash
sudo journalctl -u cryptology -f
```

### 3.9 `master`'a Yeni Kod Merge Edildiğinde Sunucuyu Güncelleme
```bash
cd /opt/cryptology
bash infra/update_server.sh
```
Bu script `git pull --ff-only`, `.venv` güncellemesi, `systemd` restart ve port `5050` kontrolünü tek seferde yapar.

### 3.10 Arkadaşına SSH Erişimi Vermek Gerekirse (`.pem` Paylaşmadan!)
Kendi `cryptology-key.pem` dosyanı gönderme. Arkadaşın kendi bilgisayarında `ssh-keygen -t ed25519` ile anahtar üretip `.pub` dosyasının içeriğini sana atsın; sen AWS terminalinde `/home/ubuntu/.ssh/authorized_keys` dosyasına ekle ve Security Group'ta arkadaşının IP'sine port `22` izni aç:

```bash
echo "ssh-ed25519 AAAA... arkadas-key" >> ~/.ssh/authorized_keys
```

### 3.11 İşin Bitince Sunucuyu Durdurma / Silme
- **Günlük test bittiğinde:** AWS Console → EC2 → Instances → `cryptology-relay` → **Instance state → Stop instance** (hesaplama ücreti durur).
- **Proje tamamen teslim edilip notlandırıldıktan sonra:** **Terminate instance** + oluşturulan Security Group / EBS volume kalıntısı varsa silinmesi kontrol edilir.

---

## Bölüm 4 — IP Nereye Girilecek? Canlı Denemeler

### 4.1 Electron Desktop Arayüzü ile Canlı İki İstemci Testi (Önerilen)
1. **Senin bilgisayarında** PowerShell'den proje kökünde çalıştır:
   ```powershell
   npm --prefix desktop/electron start
   ```
2. Açılan **Bağlantı Ayarları** penceresinde (`Ctrl+,` ile de açılır):
   - **Arka Uç IPC Köprüsü:** `Canlı Python Core (client_bridge.py · JSON Lines)`
   - **Sunucu IP / Host:** `SERVER_IP` *(AWS Public IPv4 adresi, ör. `18.194.25.101`; yerel tek PC denemesinde `127.0.0.1`)*
   - **TCP Port:** `5050`
   - **İstemci Kimliği:** Senin PC'de **`client-a`**, arkadaşının PC'sinde **`client-b`**
   - **Çalışma Modu:** Sunucuda ne ayarlıysa aynısı (`Güvenli (AES-128-GCM)` veya `Güvensiz (Plaintext Lab)`)
   - **Anahtar Değişimi Algoritması:** Sunucuda ne ayarlıysa aynısı (`ml-kem-768`, `ecdh`, `dh-2048` veya `rsa-oaep`)
   - **Sunucu Ed25519 Parmak İzi:** İsteğe bağlı; sunucudaki `journalctl` çıktısında gördüğün 64 karakterlik hex parmak izini yapıştırabilirsin (boş bırakılırsa TOFU kullanılır).
3. **Bağlan / Güncelle** butonuna bas. Üst kısımda yeşil **`AES-128-GCM · ML-KEM-768`** (veya seçilen algoritma) etiketi görünür.
4. **Hafta 2 Electron Araçları & Kısayollar:**
   - **`Ctrl+Shift+T` (Bağlantı Testi):** Sunucu TCP erişilebilirliğini ve RTT süresini (ms) ölçer, aktif oturum bilgilerini gösterir.
   - **`Ctrl+O` (PDF Gönder):** PDF seçip karşı tarafa gönderir; ilerleme çubuğunun `%0 → %100`, teslim tikinin `✓ Sunucuda` → `✓✓ İletildi` ve karşı tarafta **`SHA-256 ✓`** olduğunu doğrularsın.
   - **`Ctrl+Shift+I` (Olay İnceleyici):** Gerçek zamanlı JSON Lines event'lerini ve `server_received` / `receiver_delivered` ACK aşamalarını gösterir; ham AES/private key/PEM bilgilerinin **asla** görünmediğini kontrol et.
   - **`Ctrl+Shift+L` (Log Dışa Aktar):** Temizlenmiş olay günlüğünü `.json` olarak kaydeder.
   - **`Ctrl+Shift+B` (Benchmark):** 4 algoritma için ölçüm çalıştırıp CSV/JSON dışa aktarır.
   - **`Ctrl+Shift+A` (Manuel AES Testi):** NIST FIPS-197 vektörü (`00112233445566778899aabbccddeeff` / `000102030405060708090a0b0c0d0e0f` → `69c4e0d86a7b0430d8cdb78070b4c55a`) ile manuel AES vs kütüphane AES eşleşmesini doğrular.
   - **`Ctrl+Shift+R` (Yeniden Bağlan):** Bağlantıyı sıfırlayıp mevcut ayarlarla tekrar bağlanır.

### 4.2 Otomatik Uzak Sunucu Smoke Scripti (`scripts/verify_remote_server.py`)
Electron'u açmadan sunucunun uçtan uca metin + çok parçalı PDF + SHA-256 aktarımını saniyeler içinde doğrulamak için:

```powershell
.\.venv\Scripts\Activate.ps1

# Güvenli mod doğrulaması (sunucudaki algoritma ile aynı olmalı):
python scripts/verify_remote_server.py --host SERVER_IP --port 5050 --mode secure --key-exchange ml-kem-768

# Güvensiz mod doğrulaması (yalnızca sentetik veri ile):
python scripts/verify_remote_server.py --host SERVER_IP --port 5050 --mode insecure --allow-remote-insecure
```

### 4.3 Terminal CLI Yöntemi (Fallback)
Electron yerine CLI ile bağlanmak istersen [config/client-a.json](file:///home/tizhqy/cryptology/config/client-a.json) (ve diğer PC'de [config/client-b.json](file:///home/tizhqy/cryptology/config/client-b.json)) içindeki `"server_host"` alanını `SERVER_IP` yap (veya geçici kopya kullan; kişisel/AWS IP'ni repoya commit etme):

```powershell
python src/clients/client-app/main.py --config config/client-a.json --mode secure --key-exchange ml-kem-768 --downloads downloads-a
```
Mesaj yazıp Enter'a bas; PDF göndermek için `/file "C:\tam\yol\test.pdf"` yaz, çıkmak için `/quit`.

---

## Bölüm 5 — Wireshark: Trafiği İzleme, Kayıt Alma ve Raporlama

### 5.1 Test Verisi Kuralı (Çok Önemli)
Tüm modlarda (`insecure`, `rsa-oaep`, `dh-2048`, `ecdh`, `ml-kem-768`) **birebir aynı sentetik metni** ve **birebir aynı sentetik PDF dosyasını** gönder ki Wireshark ekran görüntüleri ve byte karşılaştırmaları elma-elma kıyaslanabilsin.
- Örnek sentetik mesaj: `Cryptology Lab Test Mesaji 2026 - Gizli Olmayan Sentetik Veri`
- Örnek sentetik PDF: Küçük (ör. ~10–50 KB), içinde düz ASCII metin geçen bir `test_belgesi.pdf` (kişisel veri içermesin).

### 5.2 Adım Adım Kayıt Alma Akışı (Her Mod İçin Tekrarlanır)
Örnek olarak **`insecure`** ve ardından **`ml-kem-768`** (ve tercihen `rsa-oaep`, `dh-2048`, `ecdh`) için şu sırayı izle:

1. **AWS'de modu ayarla** (Bölüm 3.8 komutlarıyla) ve servisi yeniden başlat.
2. **AWS terminalinde sunucu tarafı yakalamayı başlat:**
   ```bash
   sudo dumpcap -i any -f "tcp port 5050" -w /tmp/server_insecure.pcapng
   ```
   *(Diğer modlar için dosya adını `/tmp/server_rsa.pcapng`, `/tmp/server_dh.pcapng`, `/tmp/server_ecdh.pcapng`, `/tmp/server_mlkem.pcapng` yap.)*
3. **Windows'ta Wireshark'ı aç:**
   - İnternete çıktığın ağ arayüzünü seç (Wi-Fi veya Ethernet; tek bilgisayarda `127.0.0.1` testi yapıyorsan `Adapter for loopback traffic capture`).
   - Üstteki **Display Filter** çubuğuna **`tcp.port == 5050`** yazıp Enter'a bas.
   - Sol üstten **Start capturing packets** (mavi yüzgeç ikonu) butonuna bas.
4. **İki Electron penceresini (veya iki PC'yi) bağla ve veri gönder:**
   - `client-a` → `client-b` yönünde sentetik metin mesajını gönder.
   - `client-a` → `client-b` yönünde sentetik PDF dosyasını gönder.
   - Teslim tikinin `✓✓ İletildi` ve `SHA-256 ✓` olduğunu gör.
5. **Kayıtları durdur ve kaydet:**
   - Windows Wireshark'ta **Stop** (kırmızı kare) → **File → Save As** → `captures\<alt_klasor>\client_<mod>.pcapng`.
   - AWS terminalinde `Ctrl+C` ile `dumpcap`'i durdur.
   - Windows PowerShell'den AWS kaydını kendi bilgisayarına çek:
     ```powershell
     scp -i "$HOME\.ssh\cryptology-key.pem" ubuntu@SERVER_IP:/tmp/server_insecure.pcapng .\captures\insecure\server_insecure.pcapng
     ```
   - AWS sunucusunda `/tmp/*.pcapng` geçici dosyalarını temizlemeyi unutma (`rm -f /tmp/server_*.pcapng`).

### 5.3 Wireshark'ta Nasıl İzlenir ve Neler Doğrulanır?
Kayıt içinde bir `TCP` paketine sağ tıkla → **Follow → TCP Stream**:

- **`insecure` modda görmen gerekenler:**
  - JSON başlıkları ve gönderdiğin metin açık şekilde okunur (`"text":"Cryptology Lab Test Mesaji..."`).
  - PDF transferinde `%PDF-1.4` başlığı ve dosya parçaları açıkça okunur.
  - **Rapor ekran görüntüsü #1:** Bu okunabilir plaintext TCP stream görüntüsü alınır.
- **`secure` modda (`rsa-oaep`, `dh-2048`, `ecdh`, `ml-kem-768`) görmen gerekenler:**
  - Handshake başlıkları (`register`, `registered`, `server_public_key`, `key_exchange`, `key_exchange_complete`) görünür.
  - `text`, `file_start`, `file_chunk`, `file_complete` çerçevelerinde `"encrypted":true,"seq":...` görülür; ancak **mesaj metni veya `%PDF-` içeriği kesinlikle okunamaz** (12 B nonce + ciphertext + 16 B GCM tag).
  - `client-a → server` akışındaki şifreli baytlar ile `server → client-b` akışındaki şifreli baytlar **farklıdır** (her istemcinin sunucuyla ayrı AES-128 oturum anahtarı ve nonce dizisi vardır).
  - **Rapor ekran görüntüsü #2:** Şifreli TCP stream görüntüsü (payload okunmuyor).
- **Ağ Boyutu Karşılaştırması İçin:**
  - Wireshark menüsünden **Statistics → Conversations → TCP** sekmesini açıp handshake sırasındaki toplam paket/byte değerlerini okuyabilirsiniz (uygulama frame byte toplamı ile TCP/IP başlık farkını arkadaşın raporda açıklayacak).

### 5.4 Hedeflenen 10 Dosyalık Capture Matrisi (`captures/`)
- `captures/insecure/client_insecure.pcapng` & `server_insecure.pcapng`
- `captures/rsa/client_secure_rsa.pcapng` & `server_secure_rsa.pcapng`
- `captures/dh/client_secure_dh.pcapng` & `server_secure_dh.pcapng`
- `captures/ecdh/client_secure_ecdh.pcapng` & `server_secure_ecdh.pcapng`
- `captures/mlkem/client_secure_mlkem.pcapng` & `server_secure_mlkem.pcapng`

*(Not: `.gitignore` içinde `*.pcapng` ignore edilmiştir; teslim paketine nasıl ekleneceğini hocanın teslim formatına göre ekipçe belirleyin, repoya gereksiz büyük ikili dosya basmayın.)*

---

## Bölüm 6 — Windows EXE Paketleme ve Temiz Test (Gün 11)

Tüm kripto testleri ve benchmarklar tamamlandıktan sonra, kullanıcının bilgisayarda Python/Node kurmadan çalıştırabileceği Windows `.exe` paketini üret:

```powershell
# 1. PyInstaller kur (.venv aktifken)
.\.venv\Scripts\Activate.ps1
python -m pip install pyinstaller

# 2. Tek komutla Python çekirdeğini + Electron masaüstü uygulamasını paketle
powershell -ExecutionPolicy Bypass -File .\desktop\electron\scripts\build-windows.ps1
```

Bu script ([build-windows.ps1](file:///home/tizhqy/cryptology/desktop/electron/scripts/build-windows.ps1)):
1. `pyinstaller --onedir --name cryptology-client --collect-all cryptography` ile `client_bridge.py` ikili klasörünü `desktop/electron/pyinstaller-dist/` içine derler (`cryptography` native ML-KEM-768 OpenSSL bağımlılıklarıyla birlikte).
2. `npm --prefix desktop/electron run build:win` ile `desktop/electron/dist/` altına Windows NSIS kurulum `.exe` ve portable `.exe` çıktılarını üretir.

**Temiz Windows Testi:**
- Üretilen portable `.exe` (veya kurulu uygulama) ile **Python/Node PATH'i olmayan** bir Windows oturumunda iki pencere aç (`client-a` ve `client-b`), AWS'deki `ml-kem-768` sunucusuna bağlan, metin + PDF gönder ve `SHA-256 ✓` doğrulamasını kontrol et.

---

## Bölüm 7 — Rapor, Commit Özeti ve Final Teslim Kontrol Listesi

### 7.1 6–10 Sayfa PDF Rapor Bölüm Dağılımı
- **Sen (1–2 ve 6–7. bölümler):**
  - Kapak, Giriş / Problem Tanımı
  - Sistem Mimarisi, AWS EC2 & Ağ/IP Tasarımı, Electron-Python IPC Yapısı
  - Wireshark Analizi (güvensiz vs güvenli, çift yönlü şifreli payload kanıtları)
  - Karşılaşılan Sorunlar & Çözümler, Sonuç, Görev Dağılımı, Ekler
- **Arkadaşın (3–5. bölümler):**
  - Güvenli İletişim Akışı (Ed25519 kimlik doğrulama, transcript, key confirmation, AES-128-GCM, nonce/replay koruması, çift ACK)
  - Dört Anahtar Değişimi Yönteminin Karşılaştırması (`RSA-2048 OAEP`, `DH-2048`, `ECDH P-256`, `ML-KEM-768`) + **4 yöntem × 10 ölçüm tablosu ve grafikleri** + Kuantum Dayanıklılığı (ML-KEM-768)
  - Manuel AES-128 Implementasyonu & Kütüphane Karşılaştırması (NIST vektörü, GCM nonce/tag/padding farkları)

### 7.2 Rapora Eklenecek Gerçek Git Commit Özeti
```powershell
git shortlog -sn --all
git log --all --format="%h | %an | %ad | %s" --date=short
```

### 7.3 Ortak Final Teslim Kontrol Listesi
- [ ] İki fiziksel istemci + AWS sunucu ile `insecure` ve `secure` modda metin & PDF + SHA-256 doğrulandı
- [ ] `rsa-oaep`, `dh-2048`, `ecdh`, `ml-kem-768` başlangıçta ve ayarlardan seçilebiliyor
- [ ] AES-128-GCM taşıma ve manuel AES-128 (NIST vektörü) karşılaştırması çalışıyor
- [ ] `results/` içinde 4 yöntem × 10 gerçek ölçüm (CSV/JSON) ve rapor tablosu hazır
- [ ] İstemci ve sunucu `.pcapng` kayıtları her iki mod için alındı ve incelendi
- [ ] Telegram benzeri Electron arayüzü + lab kısayolları (`Ctrl+,`, `Ctrl+Shift+B/I/A/T/L/R`, `Ctrl+O`) + Windows `.exe` çalışıyor
- [ ] `README.md` hangi bilgisayarda hangi programın çalıştırılacağını net anlatıyor
- [ ] 6–10 sayfa PDF rapor, grup bilgi formu ve gerçek teslim tarihi kontrol edildi
- [ ] **Teslim sonrası AWS EC2 instance durduruldu / silindi ve fatura ekranı (`0 USD`) kontrol edildi**
