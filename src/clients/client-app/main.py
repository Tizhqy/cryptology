"""CLI wrapper around ClientCore; use separate configs for Client A and Client B."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

APP_ROOT = Path(__file__).resolve().parent
SOURCE_ROOT = Path(__file__).resolve().parents[3] / "src"
for path_entry in (str(APP_ROOT), str(SOURCE_ROOT)):
    if path_entry not in sys.path:
        sys.path.insert(0, path_entry)

from application.client_core import ClientCore  # noqa: E402
from shared.crypto import SUPPORTED_KEY_EXCHANGE_METHODS  # noqa: E402
from shared.protocol.framing import ProtocolError  # noqa: E402

# Backward-compatible alias for integration tests and direct imports.
Client = ClientCore


def main() -> None:
    """Load client config, connect ClientCore, and run interactive terminal loop."""
    parser = argparse.ArgumentParser(description="Cryptology lab client")
    parser.add_argument("--config", required=True, help="Path to client-a.json or client-b.json")
    parser.add_argument("--mode", choices=["insecure", "secure"], required=True)
    parser.add_argument(
        "--key-exchange",
        choices=list(SUPPORTED_KEY_EXCHANGE_METHODS),
        default="rsa-oaep",
    )
    parser.add_argument("--pinned-fingerprint", default=None)
    parser.add_argument("--downloads", default="downloads")
    arguments = parser.parse_args()
    settings = json.loads(Path(arguments.config).read_text(encoding="utf-8"))

    client = ClientCore(
        settings,
        arguments.mode,
        arguments.downloads,
        key_exchange=arguments.key_exchange,
        pinned_server_fingerprint=arguments.pinned_fingerprint,
    )
    try:
        client.connect()
        print("Type a message, /file <path-to-pdf>, or /quit")
        while True:
            command = input("> ").strip()
            if command == "/quit":
                break
            if command.startswith("/file "):
                client.send_pdf(Path(command[6:].strip().strip('"')))
            elif command:
                client.send_text(command)
    except (OSError, ValueError, ConnectionError, ProtocolError) as error:
        print(f"Client error: {error}")
        raise SystemExit(1) from error
    finally:
        client.close()


if __name__ == "__main__":
    main()
