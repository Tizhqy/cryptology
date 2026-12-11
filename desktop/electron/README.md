# Electron Desktop Adapter

Telegram Desktop benzeri güvenli mesajlaşma arayüzü ve `docs/IPC_CONTRACT.md` uyumlu JSON Lines IPC kabuğu.

## Mimari ve Güvenlik Sınırı

- **`main/`**: Sertleştirilmiş `BrowserWindow` (`contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`), native PDF dosya seçici (`dialog.showOpenDialog`) ve arka uç köprü yönlendiricisi (`mock-bridge.js`, ilerleyen adımda Python `client_bridge.py` `spawn` adaptörü).
- **`preload/preload.js`**: Ham `ipcRenderer` nesnesini dışarı açmadan yalnızca izinli `window.cryptologyBridge` çağrılarını sunar.
- **`shared/ipc-contract.js`**: Tüm komutları şemaya göre doğrular ve özel anahtar / PEM sızıntılarını (`session_key`, `private_key`, `-----BEGIN ... PRIVATE KEY-----`) reddeder/maskeler.
- **`renderer/`**: Telegram benzeri sol konuşma listesi, sağ sohbet zaman çizelgesi, çift kademeli teslim tıkları (`✓` / `✓✓`) ve ilk açılış / yeniden bağlanma (reconnect) destekli Bağlantı Ayarları penceresi. **Renderer katmanında hiçbir AES, RSA, DH, ECDH, ML-KEM veya TCP socket kodu bulunmaz.**
- **`tests/`**: `node --test` ile çalışan IPC şema, güvenlik politikası, mock event motoru ve renderer state testleri.

## Çalıştırma ve Testler

```powershell
cd desktop/electron

# Birim ve kontrat testlerini çalıştır (harici paket kurulumu gerektirmez):
npm test

# Electron masaüstü arayüzünü mock event akışıyla başlat:
npm install
npm run dev
```
