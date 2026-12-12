# Electron Desktop Adapter

Telegram Desktop benzeri güvenli mesajlaşma arayüzü ve [docs/IPC_CONTRACT.md](../../docs/IPC_CONTRACT.md) uyumlu JSON Lines IPC kabuğu.

## Mimari ve Güvenlik Sınırı

- **`main/index.js` & `window-security.js`**: Sertleştirilmiş `BrowserWindow` (`contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`), native PDF dosya seçici (`dialog.showOpenDialog`), güvenli klasörde gösterme (`shell.showItemInFolder`) ve canlı Python / Mock arka uç yöneticisi.
- **`main/python-bridge.js`**: `src/clients/client-app/client_bridge.py` alt sürecini `shell: false`, `PYTHONUTF8=1` ve `PYTHONUNBUFFERED=1` ile başlatır; `stdout` üzerinden satır bazlı NDJSON olaylarını okur ve `stderr` loglarını ayırır.
- **`main/mock-bridge.js`**: Sunucu gerektirmeden tüm IPC komutlarını, kademeli PDF ilerleme olaylarını ve bağlantı kopma senaryolarını simüle eder.
- **`preload/preload.js`**: Ham `ipcRenderer` nesnesini dışarı açmadan yalnızca izinli `window.cryptologyBridge` metotlarını sunar.
- **`shared/ipc-contract.js`**: Tüm komutları doğrular ve özel anahtar / PEM sızıntılarını (`session_key`, `private_key`, `-----BEGIN ... PRIVATE KEY-----`) maskeler.
- **`renderer/`**: Telegram benzeri sol konuşma listesi, sağ sohbet zaman çizelgesi, online/offline durum çubuğu, 4 aşamalı teslim göstergeleri (`⏳` / `✓` / `✓✓` / `!`), parçalı PDF ilerleme çubuğu (`%0 -> %100`), `SHA-256 ✓` rozeti ve Bağlantı Ayarları penceresi. **Renderer katmanında hiçbir kriptografi veya TCP socket kodu bulunmaz.**
- **`tests/`**: `node --test` ile çalışan birim, kontrat, renderer state ve **canlı Python `client_bridge.py` + `RelayServer` uçtan uca smoke testleri**.

## Çalıştırma ve Test Komutları

```powershell
cd desktop/electron

# Birim, kontrat ve canlı Python core smoke testlerini çalıştır (12/12 test):
npm test

# Bağımlılıkları yükle (yalnız ilk kurulumda):
npm install

# Canlı Python Core (client_bridge.py) köprüsüyle başlat:
npm start

# Çevrimdışı Mock Simülatör moduyla başlat:
npm run dev
```

Ayrıntılı iki pencereli demo ve devir notları için [docs/HANDOVER_UI_AWS_DAY7.md](../../docs/HANDOVER_UI_AWS_DAY7.md) belgesine bakın.
