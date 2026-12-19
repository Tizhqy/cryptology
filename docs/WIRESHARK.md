# Wireshark Packet Capture & Analysis Guide

## Wi-Fi experiment on 16 December 2026

The two Windows Wi-Fi captures show the server at `10.61.187.165:5050` forwarding client B’s text and PDF to client A at `10.61.187.153`. Both files start after connection setup. The secure file name identifies the intended method, but the captured frames do not include the handshake.

| Server capture | Packets | Captured bytes | TCP payload bytes | PDF signature |
|---|---:|---:|---:|---|
| `insecure/server_insecure.pcapng` | 15 | 20812 | 20002 | visible |
| `mlkem/server_secure_mlkem.pcapng` | 18 | 21564 | 20592 | absent |

The five existing Windows client files were captured on loopback. Matching client-side Wi-Fi captures are pending. Start both captures before connecting. Keep these files separate from the loopback runs and preserve the existing server files. See the [two-computer demo](../README.md) for the steps. AWS is optional.

## 1. Rules & Data Hygiene

- Capture on **both sides** (Client Windows machine + server on the same Wi-Fi network or AWS EC2) for each operating mode.
- Always use **synthetic test messages and synthetic PDFs** (never personal data or secrets).
- Display filter on Windows Wireshark:
  ```text
  tcp.port == 5050
  ```
- Capture filter on a Linux server:
  ```bash
  sudo dumpcap -i any -f "tcp port 5050" -w /tmp/server_<mode>.pcapng
  ```
- Download from AWS to Windows:
  ```powershell
  scp -i "$HOME\.ssh\cryptology-key.pem" ubuntu@SERVER_IP:/tmp/server_insecure.pcapng .\captures\insecure\server_insecure.pcapng
  ```

## 2. Recommended Capture Matrix

Send the **exact same synthetic text** and **exact same synthetic PDF** in every run so packet sizes and payload visibility can be compared directly.

| File Path | Capture Side | Mode & Algorithm | Expected Observation |
|---|---|---|---|
| `captures/insecure/client_insecure.pcapng` | Client (Windows) | `insecure` | Plaintext UTF-8 text and `%PDF-1.4` bytes are directly readable via *Follow TCP Stream*. |
| `captures/insecure/server_insecure.pcapng` | Server (Wi-Fi or AWS) | `insecure` | Server receives and forwards plaintext text and PDF chunks on port 5050. |
| `captures/rsa/client_secure_rsa.pcapng` | Client (Windows) | `secure`, `rsa-oaep` | RSA public key PEM + 256 B wrapped key visible in handshake; all text/PDF payloads are opaque ciphertext + 12 B nonce + 16 B tag. |
| `captures/rsa/server_secure_rsa.pcapng` | Server (Wi-Fi or AWS) | `secure`, `rsa-oaep` | Separate session handshakes for `client-a` and `client-b`; outgoing frames to `client-b` have different ciphertext/nonces than incoming frames from `client-a`. |
| `captures/dh/client_secure_dh.pcapng` | Client (Windows) | `secure`, `dh-2048` | 256 B ephemeral DH public values exchanged; application payloads encrypted. |
| `captures/dh/server_secure_dh.pcapng` | Server (Wi-Fi or AWS) | `secure`, `dh-2048` | Server-side DH-2048 handshake and re-encrypted relay frames. |
| `captures/ecdh/client_secure_ecdh.pcapng` | Client (Windows) | `secure`, `ecdh` | Compact P-256 public key exchange; encrypted application frames. |
| `captures/ecdh/server_secure_ecdh.pcapng` | Server (Wi-Fi or AWS) | `secure`, `ecdh` | Server-side ECDH handshake and encrypted relay. |
| `captures/mlkem/client_secure_mlkem.pcapng` | Client (Windows) | `secure`, `ml-kem-768` | ~1184 B ML-KEM public key + ~1088 B ciphertext in handshake; encrypted application frames. |
| `captures/mlkem/server_secure_mlkem.pcapng` | Server (Wi-Fi or AWS) | `secure`, `ml-kem-768` | Server-side ML-KEM-768 handshake and encrypted relay. |

## 3. What to Verify in Wireshark

1. **Insecure**: Right-click a TCP packet on port 5050 -> *Follow -> TCP Stream*. Confirm the test message and PDF header/contents are readable.
2. **Secure**: Follow the TCP Stream for `client-a -> server` and `server -> client-b`:
   - Confirm handshake headers (`register`, `registered`, `server_public_key`, `key_exchange`, `key_exchange_complete`) are present.
   - Confirm `text`, `file_start`, `file_chunk`, `file_complete` headers show `"encrypted":true,"seq":...` while payloads contain random-looking bytes (no readable message text or `%PDF-`).
   - Confirm `client-a -> server` ciphertext differs from `server -> client-b` ciphertext (distinct per-client AES-128 keys and nonces).

## 4. Automated `.pcapng` & Handshake Byte Overhead Analyzer

Run `scripts/analyze_wireshark_captures.py` to inspect all `.pcapng` files in `captures/` and compare the loopback handshake frame sizes with a model assuming 54 header bytes per segment and three TCP ACKs:

```powershell
python scripts/analyze_wireshark_captures.py
```

| Method | `server_public_key` (`B`) | `key_exchange` (`B`) | `key_exchange_complete` (`B`) | App Frame Total (`B`) | TCP Data Segments (`MSS=1460`) | L2–L4 Headers + ACKs (`B`) | Estimated Ethernet Total (`B`) |
|---|---|---|---|---|---|---|---|
| `rsa-oaep` | 759 | 361 | 193 | **1313** | 3 | 324 | **1637** |
| `dh-2048` | 563 | 360 | 192 | **1115** | 3 | 324 | **1439** |
| `ecdh` | 368 | 165 | 189 | **722** | 3 | 324 | **1046** |
| `ml-kem-768` | 1495 | 1196 | 195 | **2886** | 4 *(split > 1460 MSS)* | 378 | **3264** |

- **Empirical Baseline Verification (`captures/insecure-client.pcapng`)**: Contains `14` TCP port `5050` packets totaling `1554` captured wire bytes carrying `774` application frame bytes (`780 B` real L2–L4 Ethernet/IPv4/TCP + SYN/SYN-ACK option & ACK/FIN overhead, confirming the exact `54 B/packet + 24 B SYN options` protocol model).
