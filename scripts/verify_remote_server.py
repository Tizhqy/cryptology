"""End-to-end TCP server deployment smoke verifier (two-client text & PDF SHA-256 check).

Connects two real ClientCore instances (client-a and client-b) to a local or remote
AWS/LAN RelayServer and verifies:
1. TCP listener reachability and connection RTT
2. Bidirectional registration (and authenticated handshake in secure mode)
3. Synthetic UTF-8 text relay + delivery acknowledgement
4. Multi-chunk synthetic PDF relay + reconstructed file size & SHA-256 verification
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import socket
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = REPO_ROOT / "src"
CLIENT_APP_ROOT = SOURCE_ROOT / "clients" / "client-app"

for entry in (str(CLIENT_APP_ROOT), str(SOURCE_ROOT)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from shared.crypto import SUPPORTED_KEY_EXCHANGE_METHODS, Stopwatch  # noqa: E402
from shared.protocol.handshake import MODE_INSECURE, MODE_SECURE, VALID_MODES  # noqa: E402

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _load_client_core_class() -> Any:
    core_path = CLIENT_APP_ROOT / "application" / "client_core.py"
    spec = importlib.util.spec_from_file_location("cryptology_smoke_client_core", core_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load ClientCore from {core_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.ClientCore


def _wait_until(predicate: Any, timeout_seconds: float) -> bool:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.015)
    return bool(predicate())


def _build_synthetic_pdf_bytes(payload_Blocks: int = 48) -> bytes:
    body = b"".join(
        f"% Synthetic Lab Smoke Test Block {idx:03d} - 0123456789ABCDEF\n".encode("ascii")
        for idx in range(payload_Blocks)
    )
    return (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        + body * 6
        + b"trailer << /Root 1 0 R >>\n%%EOF\n"
    )


def _client_settings(host: str, port: int, client_id: str, chunk_size: int = 4096) -> dict[str, Any]:
    return {
        "node": {
            "role": "client",
            "client_id": client_id,
            "server_host": host,
            "server_port": port,
        },
        "transfer": {
            "max_file_size_bytes": 5 * 1024 * 1024,
            "chunk_size_bytes": chunk_size,
        },
    }


def run_remote_smoke_test(
    host: str,
    port: int = 5050,
    *,
    mode: str = MODE_INSECURE,
    key_exchange: str = "rsa-oaep",
    pinned_fingerprint: str | None = None,
    timeout_seconds: float = 8.0,
    allow_remote_insecure: bool = False,
    work_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Execute a full two-client text + multi-chunk PDF smoke test against host:port."""
    normalized_host = host.strip()
    if not normalized_host:
        raise ValueError("Target host must not be empty.")
    if not 1 <= int(port) <= 65535:
        raise ValueError(f"Invalid TCP port: {port}")
    if mode not in VALID_MODES:
        raise ValueError(f"Unsupported mode: {mode}")
    if mode == MODE_SECURE and key_exchange not in SUPPORTED_KEY_EXCHANGE_METHODS:
        raise ValueError(f"Unsupported key_exchange: {key_exchange}")

    if mode == MODE_INSECURE and normalized_host.lower() not in LOOPBACK_HOSTS:
        if not allow_remote_insecure:
            raise ValueError(
                f"Refusing to run insecure plaintext smoke test against remote host "
                f"'{normalized_host}' without explicit allow_remote_insecure=True "
                f"(--allow-remote-insecure). Ensure /32 Security Group restriction first."
            )

    # 1. Raw TCP reachability probe
    with Stopwatch() as probe_timer:
        with socket.create_connection((normalized_host, port), timeout=timeout_seconds):
            pass
    tcp_connect_ms = round(probe_timer.elapsed_ms, 3)

    ClientCore = _load_client_core_class()

    with tempfile.TemporaryDirectory(dir=work_dir) as tmp_root:
        tmp_path = Path(tmp_root)
        dl_a = tmp_path / "downloads-a"
        dl_b = tmp_path / "downloads-b"
        source_pdf = tmp_path / "remote_smoke_synthetic.pdf"
        expected_pdf_bytes = _build_synthetic_pdf_bytes()
        expected_pdf_sha256 = hashlib.sha256(expected_pdf_bytes).hexdigest()
        source_pdf.write_bytes(expected_pdf_bytes)

        client_a = ClientCore(
            _client_settings(normalized_host, port, "client-a", chunk_size=2048),
            mode,
            str(dl_a),
            key_exchange=key_exchange,
            pinned_server_fingerprint=pinned_fingerprint,
            silent=True,
        )
        client_b = ClientCore(
            _client_settings(normalized_host, port, "client-b", chunk_size=2048),
            mode,
            str(dl_b),
            key_exchange=key_exchange,
            pinned_server_fingerprint=pinned_fingerprint,
            silent=True,
        )

        try:
            # 2. Connect both clients
            client_b.connect()
            client_a.connect()

            # 3. Synthetic text message transfer (Client A -> Server -> Client B)
            synthetic_text = f"[SMOKE-TEST] Synthetic message via {mode}/{key_exchange if mode == MODE_SECURE else 'plaintext'}"
            msg_id = client_a.send_text(synthetic_text)

            text_ok = _wait_until(
                lambda: any(m.get("message_id") == msg_id for m in client_b.received_messages),
                timeout_seconds,
            )
            if not text_ok:
                raise TimeoutError(
                    f"Timed out waiting for synthetic text delivery on client-b (errors={client_b.received_errors})"
                )

            delivered_msg = next(m for m in client_b.received_messages if m.get("message_id") == msg_id)
            if delivered_msg.get("text") != synthetic_text:
                raise RuntimeError("Delivered text content did not match sent synthetic text.")

            # 4. Multi-chunk synthetic PDF transfer + SHA-256 verification
            file_id = client_a.send_pdf(source_pdf)
            pdf_ok = _wait_until(
                lambda: any(f.get("file_id") == file_id for f in client_b.received_files),
                timeout_seconds,
            )
            if not pdf_ok:
                raise TimeoutError(
                    f"Timed out waiting for synthetic PDF delivery on client-b (errors={client_b.received_errors})"
                )

            file_record = next(f for f in client_b.received_files if f.get("file_id") == file_id)
            saved_bytes = Path(file_record["saved_path"]).read_bytes()
            actual_sha256 = hashlib.sha256(saved_bytes).hexdigest()
            if saved_bytes != expected_pdf_bytes or actual_sha256 != expected_pdf_sha256:
                raise RuntimeError("Reconstructed PDF failed byte/SHA-256 integrity verification.")

            return {
                "ok": True,
                "host": normalized_host,
                "port": int(port),
                "mode": mode,
                "algorithm": key_exchange if mode == MODE_SECURE else None,
                "server_fingerprint": client_a.verified_server_fingerprint,
                "tcp_connect_ms": tcp_connect_ms,
                "text_verified": True,
                "pdf_verified": True,
                "pdf_size_bytes": len(expected_pdf_bytes),
                "pdf_sha256": actual_sha256,
            }
        finally:
            client_a.close()
            client_b.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Verify local or AWS EC2 RelayServer with two-client text and PDF transfer"
    )
    parser.add_argument("--host", default="127.0.0.1", help="Server IP or hostname")
    parser.add_argument("--port", type=int, default=5050, help="Server TCP port (default: 5050)")
    parser.add_argument("--mode", choices=["insecure", "secure"], default="insecure")
    parser.add_argument(
        "--key-exchange",
        choices=list(SUPPORTED_KEY_EXCHANGE_METHODS),
        default="rsa-oaep",
    )
    parser.add_argument("--pinned-fingerprint", default=None)
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument(
        "--allow-remote-insecure",
        action="store_true",
        help="Explicitly confirm /32 allowlisted lab target when testing insecure mode over non-loopback IP",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON result only")
    args = parser.parse_args()

    try:
        summary = run_remote_smoke_test(
            args.host,
            args.port,
            mode=args.mode,
            key_exchange=args.key_exchange,
            pinned_fingerprint=args.pinned_fingerprint,
            timeout_seconds=args.timeout,
            allow_remote_insecure=args.allow_remote_insecure,
        )
    except Exception as error:
        if args.json:
            print(json.dumps({"ok": False, "error": str(error)}))
        else:
            print(f"[SMOKE-FAIL] {error}", file=sys.stderr)
        raise SystemExit(1) from error

    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"[SMOKE-OK] {summary['host']}:{summary['port']} "
            f"(mode={summary['mode']}, alg={summary['algorithm']}, connect={summary['tcp_connect_ms']} ms) "
            f"-> Text & PDF ({summary['pdf_size_bytes']} B, sha256={summary['pdf_sha256'][:16]}...) VERIFIED"
        )


if __name__ == "__main__":
    main()
