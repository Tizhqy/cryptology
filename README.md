## Grup Projesi

| Ogrenci No | Ad Soyad | GitHub |
| --- | --- | --- |
| 445841 | Yusuf Tan DURMUŞ | YusufTanDURMUS |
| 458364 | Mehmet Eren BAYRAKTAR | Tizhqy |
| 445851 | Ömer Eren HALİLOĞLU | ? |

Yusuf git hesabinda bir yanlislik yapmis ve commitleri yanlis sekilde atmis. merge edilen commitlerde Tizhqy disindaki commitler "Yusuf" bundan sonra YusufTanDurmus hesabiyle commit atmaya devam edecek. İkisi de ayni kisi yani.

# Cryptology Security Lab

Egitim amacli guvenli haberlesme ve kriptoloji projesi.

Proje bir sunucu ve ayni client uygulamasinin iki instance'i ile calisir. Client A ve Client B ayni bilgisayarda veya farkli bilgisayarlarda olabilir. Mesaj ve PDF dosyalari guvensiz modda acik, guvenli modda AES-128 ile aktarilir. AES anahtari RSA-2048, DH-2048, ECDH veya ML-KEM ile kurulur.

## Durum

- **Insecure mod**: Client A -> Server -> Client B plaintext mesaj ve PDF aktarimi calisiyor.
- **Secure mod (AES-128-GCM + 4 Anahtar Dagitim Yontemi)**:
  - Her iki istemci sunucuyla bagimsiz handshake yaparak ayri 16-byte AES-128 oturum anahtari kurar: `rsa-oaep`, `dh-2048` (RFC 3526 Group 14), `ecdh` (P-256) veya `ml-kem-768` (FIPS 203 post-quantum KEM).
  - Sunucu Ed25519 kimlik imzasi (opsiyonel SHA-256 fingerprint sabitleme), transcript-bagli `key_confirm` MAC, yon-etiketli 12-byte nonce, AAD baglama, tekil-artan `seq` replay korumasi ve iki asamali ACK (`server_received` / `receiver_delivered`) aktiftir.
  - Sunucu gelen sifreli metni cozer/yazar, PDF'yi dogrular ve kaydeder; diger istemciye o istemcinin anahtariyla yeniden sifreleyerek iletir.
- **Electron IPC Koprusu & ClientCore**: `ClientCore` terminal I/O'dan ayrildi; `src/clients/client-app/client_bridge.py` JSON Lines stdin/stdout sozlesmesini (`connect`, `send_message`, `send_file`, `run_benchmark`, `run_aes_test`, `get_status`, `disconnect`) saglar.
- **Manuel AES deneyleri**: `experiments/manual_aes/mehmet_aes.py` ve `yusuf_aes.py` NIST vektorleri ve `cryptography` karsilastirmalariyla dogrulandi.
- **Siradaki adimlar (Gun 8–14)**: Electron arayuz entegrasyonu, AWS & istemci Wireshark `.pcapng` kayitlari, 4x10 resmi benchmark ve 6–10 sayfalik teknik PDF rapor.

## Tamamlanan Dosyalar

- `src/shared/protocol/framing.py`: TCP byte akisina 4-byte header uzunlugu, JSON header ve binary payload yapisini ekler; tam frame gonderip alir.
- `src/shared/protocol/handshake.py`: Handshake mesaj basliklari, dogrulama ve TCP wire-byte olcum yardimcilari.
- `src/shared/crypto/aes_gcm.py` & `src/server/infrastructure/cryptography/aes_gcm.py`: Yon-bazli nonce, AAD, replay korumali `SecureChannel` AES-128-GCM tasima katmani.
- `src/shared/crypto/identity.py`: Sunucu Ed25519 kimlik imzasi ve fingerprint pinleme dogrulamasi.
- `src/shared/crypto/key_exchange.py`: Ortak `ServerKeyExchangeProvider` / `ClientKeyExchangeProvider` arayuzu, transcript hash ve `key_confirm` MAC.
- `src/shared/crypto/rsa_oaep.py`: RSA-2048 OAEP (SHA-256) anahtar sarma/acma.
- `src/shared/crypto/dh_2048.py`: RFC 3526 Group 14 ephemeral DH-2048, alt-grup dogrulamasi ve HKDF-SHA256.
- `src/shared/crypto/ecdh_p256.py`: ECDH NIST P-256 ephemeral anahtar degisimi, nokta dogrulamasi ve HKDF-SHA256.
- `src/shared/crypto/ml_kem_768.py`: FIPS 203 ML-KEM-768 post-kuantum KEM (`cryptography>=50.0.2`) ve HKDF-SHA256.
- `src/shared/crypto/metrics.py`: Handshake sure ve wire-byte olcum kaydedicisi (JSON/CSV export).
- `src/server/main.py` & `src/server/relay.py`: Insecure/secure relay server (`rsa-oaep`, `dh-2048`, `ecdh`, `ml-kem-768`), `-m src.server.main` ve `--non-interactive` systemd destegi.
- `src/clients/client-app/application/client_core.py`, `gui-bridge/ipc_bridge.py`, `client_bridge.py`, `main.py`: Terminal I/O'dan ayrilmis `ClientCore`, JSON Lines IPC koprusu ve CLI client.
- `config/server.json`, `config/client-a.json`, `config/client-b.json`: Server adresi, port, client kimligi ve transfer limitlerini tanimlar.
- `experiments/manual_aes/mehmet_aes.py`, `experiments/manual_aes/yusuf_aes.py`, `experiments/manual_aes/MANUEL_AES_RAPORU.md`: Uygulama ag akisindan bagimsiz manuel AES deneyleri ve Bölüm 5 analizi.
- `docs/` (`HANDOVER_DAY7.md`, `CHEAT_SHEET.md`, `IPC_CONTRACT.md`, `PROTOCOL.md`, `ARCHITECTURE.md`, `SETUP_WINDOWS.md`, `SETUP_AWS.md`, `WIRESHARK.md`, `BENCHMARK.md`, `TASK_DISTRIBUTION.md`) ve `infra/` (`cryptology.service`, `deploy.sh`).
- `tests/`: Unit, experiment, contract (IPC bridge) ve integration testleri (insecure relay, AES-GCM, RSA-OAEP, DH-2048, ECDH, ML-KEM-768, replay/tamper/downgrade).

## Insecure Aktarim Akisi

1. `src/server/main.py`, `config/server.json` dosyasindan `0.0.0.0:5050` adresini ve transfer limitlerini okur; relay server'i baslatir.
2. Client A ve Client B, kendi JSON config dosyalarindaki server adresine baglanir ve `register` frame'iyle client kimliklerini bildirir.
3. Client A metin gonderirken metni UTF-8 byte'larina cevirir. `send_frame()` JSON header'a payload uzunlugunu ekler ve header ile payload'i TCP uzerinden yollar.
4. Server `receive_frame()` ile frame'i alir. `relay.py`, `receiver_id` ile Client B'yi bulur; plaintext'i konsola yazar, ayni payload'i B'ye iletir ve A'ya ACK gonderir.
5. PDF aktariminda Client A once `file_start` metadata frame'ini, ardindan sirali `file_chunk` frame'lerini ve son olarak `file_complete` frame'ini yollar.
6. Server her chunk'in sirasini ve boyutunu kontrol eder, PDF'yi `received/` altina yazar ve aliciya aktarir. Tamamlaninca toplam boyut ve SHA-256 degerini dogrular.
7. Client B chunk'lari `downloads/` altinda yeniden birlestirir ve SHA-256 degerini kontrol eder. Bu modda payload sifresiz oldugu icin Wireshark'ta okunabilir.

AES-GCM adapter'i bu akistan henuz cagrilmaz. Guvenli akista her client'in ayri AES session key'i olacak; server A'dan gelen veriyi A'nin key'iyle cozecek ve B'ye B'nin key'iyle yeniden sifreleyecek. Nonce ve ciphertext/tag frame payload'inda tasinacak; key exchange ve server adapter'i henuz yapilmadi.

## Mimari ilkeler

- API/controller katmani ince kalir; is kurali `application` katmaninda uygulanir.
- `domain` dis sistemleri ve frameworkleri bilmez.
- Dis bagimliliklar `infrastructure` adapter'lariyla sisteme girer.
- Tek client uygulamasi guvenli/güvensiz davranisi config profiliyle secer; iki ayri client kodu kopyalanmaz.
- Kriptografi deneyleri uretim akisi disinda tutulur.
- Uretim haberlesmesi kutuphaneli AES-128-GCM kullanir; manuel AES ayri deney ve test modudur.
- RSA, DH, ECDH ve ML-KEM yalnizca AES session key kurmak icin kullanilir; PDF dogrudan public-key algoritmasiyla sifrelenmez.
- Config JSON ile tekrar edilebilir deneyler, 10-15 olcum ve JSON/CSV rapor ciktilari uretilir.
- Secret, private key, kisisel veri ve trafik kaydi repoya girmez.
- Guvenliksiz profil sadece izole egitim ortami ve allowlist hedefler icin etkin olabilir.

## Klasorler

- `src/server`: Sunucu ve katmanli uygulama.
- `src/clients`: Tek client core'u, CLI adapter'i ve ileride Electron bridge'i.
- `src/shared`: API sozlesmeleri, ortak modeller ve config semalari.
- `experiments`: Haftalik kriptoloji deneyleri.
- `tests`: Unit, integration, contract ve security regression testleri.
- `config`: Server, Client A/B ve guvenli/güvensiz/key-exchange profilleri.
- `desktop/electron`: Core'a baglanan opsiyonel masaustu arayuzu taslagi.
- `infra`: Docker, TLS lab ve gozlemleme altyapisi.
- `docs`: Mimari kararlar, tehdit modeli ve deney notlari.
- `scripts`: Tekrarlanabilir gelistirme ve kontrol komutlari.

## Baslangic (Windows & AWS)

Detayli kurulum ve Wireshark rehberleri icin [docs/SETUP_WINDOWS.md](docs/SETUP_WINDOWS.md), [docs/SETUP_AWS.md](docs/SETUP_AWS.md) ve [docs/WIRESHARK.md](docs/WIRESHARK.md) dosyalarina bakin.

Python 3.12 kullanin ve bagimliliklari kurun: `python -m pip install -r requirements.txt`.

### Guvensiz Mod (`insecure`)

1. Terminal 1'de sunucuyu baslatin:

```powershell
python src/server/main.py --config config/server.json --mode insecure
```

2. Terminal 2'de Client B'yi baslatin:

```powershell
python src/clients/client-app/main.py --config config/client-b.json --mode insecure --downloads downloads-b
```

3. Terminal 3'te Client A'yi baslatin:

```powershell
python src/clients/client-app/main.py --config config/client-a.json --mode insecure --downloads downloads-a
```

### Guvenli Mod (`secure`: `rsa-oaep`, `dh-2048`, `ecdh`, `ml-kem-768`)

1. Terminal 1 (Server):

```powershell
python src/server/main.py --config config/server.json --mode secure --key-exchange ml-kem-768
```
*(Alternatif: `python -m src.server.main --config config/server.json --mode secure --key-exchange ml-kem-768`)*

2. Terminal 2 (Client B) ve Terminal 3 (Client A):

```powershell
python src/clients/client-app/main.py --config config/client-b.json --mode secure --key-exchange ml-kem-768 --downloads downloads-b
python src/clients/client-app/main.py --config config/client-a.json --mode secure --key-exchange ml-kem-768 --downloads downloads-a
```

*(Opsiyonel: `--pinned-fingerprint <SUNUCU_SHA256_FINGERPRINT>` ile sunucu Ed25519 kimligini sabitleyin.)*

Client A'da normal yazi mesaj gonderir. PDF icin `/file "C:\\path\\sample.pdf"`, cikmak icin `/quit` yazin. Client B gelen mesaji ve dosyayi alir. Server'in durdugu bilgisayarda `received/`, Client'larda belirtilen `--downloads` klasoru olusur.

Iki farkli bilgisayarda (ornegin AWS EC2 sunucu + yerel Windows istemciler) calistirirken `client-a.json` ve `client-b.json` icindeki `server_host` degerini Server'in IP adresi yapin ve TCP `5050` portuna izin verin. Yalnizca kendi laboratuvar sistemlerinizde ve sentetik veriyle test edin.

## Test

```powershell
python -m pytest -v
```

## Uygulama sirasi

1. Insecure baseline icin iki bilgisayarda Wireshark kaydi alip `.pcapng` dosyalarini `captures/` altina koy.
2. RSA-OAEP ile her client icin AES-128 session key kurulumunu ekle ve key exchange testlerini yaz.
3. Server infrastructure katmanina AES-GCM adapter'i ekle; client ve server adapter'larini secure text akisina bagla.
4. Secure PDF aktariminda her chunk'i sifrele; nonce, metadata/AAD, tag dogrulamasi ve hata durumlarini test et.
5. Insecure testlerin bozulmadigini, secure text/PDF round-trip ve degistirilmis ciphertext'in reddedildigini dogrula; sonra ikinci Wireshark kaydini al.
6. DH-2048, ECDH ve ML-KEM-768 key exchange provider'larini ayni sozlesmeye ekle; her yontem icin 10 olcum alip sure ve paket boyutu ortalamalarini JSON/CSV'ye yaz.
7. Manuel AES raporunu, Wireshark analizini ve gorev dagilimini tamamla; masaustu arayuzunu (Electron veya baska secenek) core kararlastiktan sonra ele al.

## Etik kullanim

Bu proje yalnizca sahibinin kontrolundeki yerel veya acikca izin verilmis lab ortamlarinda kullanilir. Gercek sistemleri taramak, kimlik bilgisi toplamak veya ucuncu taraf trafigini incelemek kapsam disidir.

Detaylar icin [SECURITY.md](SECURITY.md), [mimari notlari](docs/architecture/README.md) ve [katki rehberine](CONTRIBUTING.md) bakin.
