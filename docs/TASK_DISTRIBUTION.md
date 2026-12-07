# Team & Task Distribution

## Group Members

| Student ID | Full Name | GitHub Handle | Primary Focus |
|---|---|---|---|
| 445841 | Yusuf Tan DURMUŞ | `YusufTanDURMUS` | Manual AES (`yusuf_aes.py`, Section 5 report), RSA-OAEP & handshake metrics, DH/ECDH/ML-KEM collaboration |
| 458364 | Mehmet Eren BAYRAKTAR | `Tizhqy` | TCP framing & insecure relay, manual AES (`mehmet_aes.py`), AES-128-GCM transport, DH-2048/protocol integration, AWS & Electron/Wireshark |
| 445851 | Ömer Eren HALİLOĞLU | *(TBD)* | Client/UI integration, testing, capture support, technical report sections |

---

## 14-Day Work Plan Alignment

- **Week 1 (Days 1–7) — Cryptography & Protocol**:
  - Day 1: Branch audit, baseline merge, IPC/Protocol/Architecture/AWS docs.
  - Day 2: End-to-end AES-128-GCM transport, direction-scoped nonces, replay protection, dual ACK.
  - Day 3: Common key-exchange provider interface, Ed25519 server identity auth, key confirmation MAC, anti-downgrade.
  - Day 4: DH-2048 (RFC 3526 Group 14) ephemeral key exchange, subgroup validation, HKDF-SHA256.
  - Day 5: ECDH P-256 provider.
  - Days 6–7: ML-KEM-768 (FIPS 203) integration, 4-method tests, JSON Lines stdin/stdout client bridge.
- **Week 2 (Days 8–14) — Electron, AWS, Wireshark & Report**:
  - Days 8–11: Electron IPC integration, benchmark & inspector views, Windows EXE packaging, AWS final deployment.
  - Days 12–14: Client & AWS Wireshark `.pcapng` captures, 6–10 page technical report PDF, final demo & presentation rehearsal.

---

## Git Commit Summary Commands (for Report Section 9)

Run before generating the final technical report:

```powershell
git shortlog -sn --all
git log --all --format="%h | %an | %ad | %s" --date=short
```
