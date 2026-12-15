"""Standalone entry point for Electron / PyInstaller JSON Lines client bridge."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    APP_ROOT = Path(sys._MEIPASS)
    BRIDGE_PATH = APP_ROOT / "gui-bridge" / "ipc_bridge.py"
    SOURCE_ROOT = APP_ROOT
else:
    APP_ROOT = Path(__file__).resolve().parent
    BRIDGE_PATH = APP_ROOT / "gui-bridge" / "ipc_bridge.py"
    SOURCE_ROOT = Path(__file__).resolve().parents[3] / "src"
    for path_entry in (str(APP_ROOT), str(SOURCE_ROOT)):
        if path_entry not in sys.path:
            sys.path.insert(0, path_entry)

# Ensure PyInstaller statically discovers core runtime modules loaded by ipc_bridge.py
import application.client_core  # noqa: E402, F401
import server.relay  # noqa: E402, F401
import shared.crypto  # noqa: E402, F401
import shared.protocol.framing  # noqa: E402, F401
import shared.protocol.handshake  # noqa: E402, F401


def main() -> None:
    """Launch the JSON Lines stdin/stdout bridge."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8")
            except Exception:
                pass
    spec = importlib.util.spec_from_file_location("cryptology_ipc_bridge", BRIDGE_PATH)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load IPC bridge from {BRIDGE_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    bridge = module.JsonLinesIpcBridge()
    bridge.run()


if __name__ == "__main__":
    main()
