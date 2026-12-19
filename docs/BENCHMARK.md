# Key Exchange Benchmark Methodology & Authentic Results

## 1. Measurement Specification (`time.perf_counter_ns()`)

For each of the 4 key distribution algorithms (`rsa-oaep`, `dh-2048`, `ecdh`, `ml-kem-768`), `KeyExchangeBenchmarkRunner` (`src/shared/crypto/benchmark_runner.py` / `scripts/run_benchmarks.py`) executes **10 completely independent handshakes** (`4 × 10 = 40` fresh trials on isolated ephemeral ports so active chat sessions are never disrupted):

1. **Key Generation Time (`server_key_generation_ms`, `client_key_generation_ms`, `avg_key_generation_ms`)**:
   - Measured separately on server and client using `Stopwatch` (`time.perf_counter_ns()`).
   - Every trial instantiates a fresh `RelayServer` so server-side asymmetric key generation (especially RSA-2048 prime generation and ML-KEM-768 lattice key generation) is genuinely re-measured on all 10 trials.
2. **Key Exchange Duration (`avg_key_exchange_ms`, RTT Included)**:
   - Fixed boundary: starts immediately after the `registered` frame is acknowledged on the client socket and stops immediately after the client verifies the server's Ed25519 signature, derives the 16-byte AES-128 session key, and verifies the HMAC-SHA256 `key_confirm` MAC in `key_exchange_complete`.
   - Explicitly **includes TCP Round-Trip Time (RTT)** across the handshake flights.
3. **Application Frame Bytes vs Wireshark Network Bytes**:
   - **`avg_network_bytes` (`bytes_sent + bytes_received`)**: Exact application-layer TCP payload bytes across the 3 key-exchange frames (`server_public_key`, `key_exchange`, `key_exchange_complete`), where each frame is `4 + len(compact_json_header) + len(payload)`.
   - **Estimated Ethernet bytes**: Adds Ethernet (`14 B`) + IPv4 (`20 B`) + TCP (`20 B`) = `54 B` per TCP segment, pure TCP ACK packets, and accounts for **TCP MSS (`1460 B`) segmentation** (`ml-kem-768`'s `1495 B` `server_public_key` frame splits into 2 TCP data segments over standard `1500 B` MTU Ethernet, adding an extra `54 B` L2–L4 header). Over real WAN/AWS links, TCP options (`12 B` timestamps) or TCP retransmissions further increase Wireshark wire totals without changing application frame bytes.
4. **Failure & Retry Transparency**:
   - Failed attempts are **never hidden**: every failed attempt or retry is written to `results/benchmark_raw.csv` with `status="failed"` and its `error` diagnostic, and summarized via `failed_attempts` and `retry_count`.

---

## 2. Authentic 4 × 10 Benchmark Summary (`results/benchmark_summary.csv`)

Reproduce at any time with:
```powershell
python scripts/run_benchmarks.py --iterations 10 --output-dir results
```

| Algorithm | Trials (Failures) | Server Keygen (`ms`) | Client Keygen (`ms`) | Total Keygen (`ms`) | Exchange + RTT (`ms`) | App Frame (`B`) | Estimated Ethernet (`B`) |
|---|---|---|---|---|---|---|---|
| **`rsa-oaep`** (2048-bit) | 10 (0) | `28.6943` | `0.0030` | `28.6974` | `1.5077` | `1313` | `1637` |
| **`dh-2048`** (RFC 3526 G14) | 10 (0) | `0.2693` | `0.2796` | `0.5488` | `56.1009` | `1115` | `1439` |
| **`ecdh`** (NIST P-256) | 10 (0) | `0.0619` | `0.0195` | `0.0814` | `0.6384` | `722` | `1046` |
| **`ml-kem-768`** (FIPS 203) | 10 (0) | `0.9644` | `0.0375` | `1.0018` | `1.3930` | `2886` | `3264` |

---

The benchmark uses loopback. The last column uses the MSS model from `scripts/analyze_wireshark_captures.py`. The CSV uses a fixed six-packet estimate, which yields 3210 B for ML-KEM instead of 3264 B. Both are estimates. The three application frames actually total 2886 B.

## 3. Comparative Analysis & Quantum Resistance Summary

- **Key Generation**: `RSA-2048` has the highest server keygen cost (`~28.7 ms`) due to probabilistic primality testing ($p, q$), whereas `ECDH P-256` (`~0.08 ms`) and `ML-KEM-768` (`~1.00 ms`) generate keys orders of magnitude faster.
- **Exchange Latency**: `ECDH P-256` is fastest (`~0.64 ms`), closely followed by post-quantum `ML-KEM-768` (`~1.39 ms`) and `RSA-2048` (`~1.51 ms`). `DH-2048` averages `~56.1 ms` because both client and server enforce full safe-prime subgroup validation ($y^q \equiv 1 \pmod p$) alongside 2048-bit modular exponentiation to prevent small-subgroup confinement attacks.
- **Bandwidth Overhead**: `ECDH P-256` is the most compact (`722 B` frame / `1046 B` wire), while `ML-KEM-768` carries the largest handshake (`2886 B` frame / `3264 B` wire: `1184 B` encapsulation key + `1088 B` lattice ciphertext).
- **Post-Quantum Security**: `RSA-2048`, `DH-2048`, and `ECDH P-256` rely on integer factorization and discrete logarithm problems, all of which are broken in polynomial time by **Shor's algorithm** on a cryptographically relevant quantum computer. **`ML-KEM-768` (Kyber, NIST FIPS 203)** is based on Module-Learning With Errors (**MLWE**), protecting session keys against *"Harvest Now, Decrypt Later"* quantum adversaries with sub-2 ms handshake latency.
