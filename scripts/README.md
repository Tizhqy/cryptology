# Scripts

Tekrarlanabilir doğrulama ve geliştirme araçları:

- `verify_remote_server.py`: Yerel veya uzak AWS EC2 / LAN `RelayServer` üzerinde TCP port erişimini ve iki istemci (`client-a` <-> `client-b`) arasında sentetik **metin** + çok parçalı **PDF (SHA-256 doğrulamalı)** aktarımını uçtan uca test eder.

> **Güvenlik Kuralı**: `verify_remote_server.py`, yerel loopback (`127.0.0.1`) dışındaki hedeflerde `insecure` mod çalıştırılırken `/32` Security Group kısıtlamasının kontrol edildiğini teyit etmek için açıkça `--allow-remote-insecure` bayrağını zorunlu tutar.
