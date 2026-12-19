"""Use the interactive server commands on an ephemeral loopback port."""

import io
import json
import sys

from server.main import main


def test_offline_demo_keeps_relay_mode_and_identity(monkeypatch, tmp_path, capsys):
    config = tmp_path / "server.json"
    config.write_text(json.dumps({
        "node": {"bind_host": "127.0.0.1", "bind_port": 0},
        "transfer": {"max_file_size_bytes": 5242880, "chunk_size_bytes": 4096},
    }), encoding="utf-8")
    commands = io.StringIO(
        "/status\n/mitm-demo\n/status\n/insecure\n/status\n/secure ml-kem-768\n/status\n/quit\n"
    )
    monkeypatch.setattr(commands, "isatty", lambda: True)
    monkeypatch.setattr(sys, "stdin", commands)
    monkeypatch.setattr(sys, "argv", [
        "main.py", "--config", str(config), "--mode", "secure", "--key-exchange", "ml-kem-768",
    ])
    monkeypatch.setattr("server.main.signal.signal", lambda *_: None)
    main()
    output = capsys.readouterr().out
    assert output.count("-> KABUL") == 2
    assert "3. B imzası, A sabit  -> RET" in output
    statuses = [line.split("[STATUS] ")[1] for line in output.splitlines() if "[STATUS]" in line]
    assert len(statuses) == 7
    assert statuses[:2] == statuses[2:4] == statuses[5:]
    assert "mode=secure" in statuses[0] and "ml-kem-768" in statuses[0]
    assert "mode=insecure" in statuses[4]
