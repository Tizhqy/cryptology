# Key Exchange Benchmark Methodology

## 1. Required Measurements (Per Course Specification)

For each of the 4 key distribution algorithms (`rsa-oaep`, `dh-2048`, `ecdh`, `ml-kem-768`), we execute **at least 10 handshakes** and compute the arithmetic mean of:

1. **Key Generation Time (`key_generation_ms`)**: Elapsed time in milliseconds (measured via `Stopwatch` / `time.perf_counter()`) to generate the ephemeral/asymmetric key material or session key.
2. **Key Exchange Duration (`key_exchange_ms`)**: End-to-end TCP handshake elapsed time in milliseconds from the start of key exchange frames to `key_exchange_complete` verification.
3. **Network Packet Size (`network_bytes`)**: Exact application wire bytes (`bytes_sent + bytes_received`) summed across the key exchange frames (`server_public_key`, `key_exchange`, `key_exchange_complete`), where each frame contributes `4 + len(encoded_json_header) + len(payload)` bytes via `calculate_frame_wire_size()`.

## 2. Data Collection & Export

`src/shared/crypto/metrics.py` (`KeyExchangeMeasurementRecorder`) stores each `KeyExchangeMetrics` sample and exports:
- `results/benchmark_raw.csv` (or JSON): all individual trial runs.
- `results/benchmark_summary.csv`: aggregated averages (`avg_key_generation_ms`, `avg_key_exchange_ms`, `min_key_exchange_ms`, `max_key_exchange_ms`, `avg_bytes_sent`, `avg_bytes_received`, `avg_network_bytes`).
- `results/benchmark_summary.json`: machine-readable summary for the Electron UI benchmark view and technical report tables.

## 3. Interpretation Notes for Report Section 4

- **RSA-2048**: Server keygen (`rsa.generate_private_key`) is expensive if done per-connection, whereas client AES-128 generation (`os.urandom(16)`) + OAEP wrap is very fast; wire size is dominated by the SPKI PEM public key + 256 B wrapped key.
- **DH-2048 (RFC 3526 Group 14)**: Uses fixed 2048-bit prime parameters (`p`, `g=2`) and generates fresh 2048-bit ephemeral exponents on both sides per handshake for forward secrecy; 256 B public values in each direction.
- **ECDH (P-256)** *(Day 5)*: Orders of magnitude smaller keys and faster modular/curve arithmetic at ~128-bit classical security.
- **ML-KEM-768 (FIPS 203)** *(Day 6–7)*: Post-quantum lattice KEM with larger wire artifacts (1184 B encapsulation key + 1088 B ciphertext) but very fast lattice operations.
