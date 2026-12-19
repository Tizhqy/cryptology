"""Run the TCP relay server and its interactive lab commands."""
# This file loads the server config, starts the relay server, and stops it when requested.

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
from pathlib import Path

SOURCE_ROOT = Path(__file__).resolve().parents[1]
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from server.identity_demo import run_identity_demo
from server.relay import RelayServer
from shared.crypto import SUPPORTED_KEY_EXCHANGE_METHODS


def main() -> None:
    # Read command-line options for the config file and lab mode.
    parser = argparse.ArgumentParser(description="Cryptology lab relay server")
    parser.add_argument("--config", default="config/server.json")
    parser.add_argument("--mode", choices=["insecure", "secure"], required=True)
    parser.add_argument(
        "--key-exchange",
        choices=list(SUPPORTED_KEY_EXCHANGE_METHODS),
        default="rsa-oaep",
    )
    parser.add_argument("--received-dir", default="received")
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Run until SIGINT/SIGTERM instead of waiting for stdin Enter (for systemd/headless).",
    )
    arguments = parser.parse_args()

    # Load server address and file transfer limits from the JSON config.
    settings = json.loads(Path(arguments.config).read_text(encoding="utf-8"))
    node = settings["node"]
    transfer = settings["transfer"]

    # Create the relay server with the settings loaded above.
    server = RelayServer(
        host=node["bind_host"],
        port=node["bind_port"],
        max_file_size_bytes=transfer["max_file_size_bytes"],
        chunk_size_bytes=transfer["chunk_size_bytes"],
        received_directory=arguments.received_dir,
        mode=arguments.mode,
        key_exchange=arguments.key_exchange,
    )

    # Start listening; the server accepts client connections in the background.
    server.start()
    fingerprint = server.identity_fingerprint()
    if fingerprint is not None:
        print(f"Server Identity Fingerprint (SHA-256): {fingerprint}", flush=True)
    stop_signal = threading.Event()

    def _handle_shutdown_signal(_signum: int, _frame: object) -> None:
        stop_signal.set()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            signal.signal(sig, _handle_shutdown_signal)

    try:
        if arguments.non_interactive or not sys.stdin.isatty():
            print("Server running in non-interactive mode. Send SIGINT/SIGTERM to stop.", flush=True)
            while not stop_signal.is_set():
                stop_signal.wait(timeout=0.5)
        else:
            print(
                "Live server commands (no restart needed):\n"
                "  /insecure                              -> Switch to plaintext lab mode\n"
                "  /secure <rsa-oaep|dh-2048|ecdh|ml-kem-768> -> Switch to secure mode + algorithm\n"
                "  /status                                -> Show active mode and connected clients\n"
                "  /mitm-demo                             -> Offline server identity check\n"
                "  /quit                                  -> Stop server",
                flush=True,
            )
            while not stop_signal.is_set():
                raw_cmd = input("server> ").strip()
                if not raw_cmd:
                    continue
                parts = raw_cmd.split()
                cmd = parts[0].lower()
                if cmd in {"/quit", "quit", "/exit", "exit"}:
                    break
                if cmd == "/mitm-demo":
                    run_identity_demo()
                    continue
                if cmd in {"/status", "status"}:
                    st = server.get_status()
                    print(
                        f"[STATUS] {st['host']}:{st['port']} | mode={st['mode']} | "
                        f"key_exchange={st['key_exchange']} | clients={st['connected_clients']}",
                        flush=True,
                    )
                    if st["server_fingerprint"]:
                        print(f"[STATUS] Ed25519 Fingerprint: {st['server_fingerprint']}", flush=True)
                    continue
                if cmd in {"/insecure", "insecure"}:
                    server.switch_mode("insecure")
                    continue
                if cmd in {"/secure", "secure"}:
                    alg = parts[1].lower() if len(parts) > 1 else server.key_exchange
                    try:
                        server.switch_mode("secure", alg)
                    except ValueError as exc:
                        print(f"[ERROR] {exc}", flush=True)
                    continue
                if cmd in SUPPORTED_KEY_EXCHANGE_METHODS:
                    server.switch_mode("secure", cmd)
                    continue
                print(
                    "Unknown command. Use: /insecure | /secure <rsa-oaep|dh-2048|ecdh|ml-kem-768> | /status | /mitm-demo | /quit",
                    flush=True,
                )
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        server.stop()


if __name__ == "__main__":
    main()


# Example: Client A sends a message to Client B through this server.
# 1. Terminal 1: start the server.
# python src/server/main.py --config config/server.json --mode insecure
#
# 2. Terminal 2: start Client B and wait for a message.
# python src/clients/client-app/main.py --config config/client-b.json --mode insecure
#
# 3. Terminal 3: start Client A.
# python src/clients/client-app/main.py --config config/client-a.json --mode insecure
#
# 4. Type a message in Client A. It sends the frame to the server.
# 5. The server uses receiver_id to forward the frame to Client B.
# 6. Client B displays the message; the server sends an ACK to Client A.
# Press Enter in Terminal 1 to stop the server.
