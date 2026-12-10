# Infrastructure & Deployment

Bu klasör AWS EC2 Ubuntu 24.04 uzak sunucu kurulumu ve servis yönetimi dosyalarını içerir:

- `cryptology.service`: `systemd` servis birimi (`/opt/cryptology` üzerinde `src/server/main.py` sunucusunu `--non-interactive` modda başlatır, `/etc/default/cryptology` üzerinden mod ve algoritma seçer).
- `deploy.sh`: İlk EC2 kurulum betiği (`python3-venv` kurulumu, `.venv` oluşturma, `requirements.txt` yükleme ve `cryptology.service` etkinleştirme).
- `update_server.sh`: Hızlı güncelleme ve sağlık doğrulama betiği (`git pull --ff-only`, bağımlılık senkronizasyonu, `systemctl restart` ve `ss -lntp` port `5050` kontrolü).

> **Güvenlik Kuralı**: Gerçek `.pem` / `.key` özel anahtarları, kişisel IP listeleri ve trafik kayıtları (`.pcapng`) asla repoya commit edilmez. Ayrıntılı kurulum ve `/32` Security Group kuralları için [docs/SETUP_AWS.md](../docs/SETUP_AWS.md) rehberine bakın.
