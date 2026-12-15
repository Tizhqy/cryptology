"""Tests for Day 8 perf_counter_ns independent key-exchange benchmark runner."""

from __future__ import annotations

import csv
import json
import time

from server.relay import RelayServer
from shared.crypto import (
    SUPPORTED_KEY_EXCHANGE_METHODS,
    KeyExchangeBenchmarkRunner,
    Stopwatch,
)


def test_stopwatch_uses_nanosecond_precision_perf_counter() -> None:
    with Stopwatch() as timer:
        time.sleep(0.002)
    ns = timer.elapsed_ns
    ms = timer.elapsed_ms
    assert isinstance(ns, int) and ns > 0
    assert abs(ms - (ns / 1_000_000.0)) < 1e-9


def test_benchmark_runner_executes_independent_handshakes_across_all_four_methods(tmp_path) -> None:
    runner = KeyExchangeBenchmarkRunner(
        algorithms=SUPPORTED_KEY_EXCHANGE_METHODS,
        iterations=2,
        max_retries_per_trial=0,
    )
    records = runner.run()
    assert len(records) == 8
    assert all(r.status == "ok" for r in records)

    # Every RSA-2048 trial creates a fresh independent server keypair (server_key_generation_ms > 0)
    rsa_records = [r for r in records if r.method == "rsa-oaep"]
    assert len(rsa_records) == 2
    assert all(r.server_key_generation_ms > 0 for r in rsa_records)
    assert all(r.client_key_generation_ms >= 0 for r in rsa_records)
    assert all(r.estimated_wireshark_bytes > r.network_bytes > 0 for r in records)

    exported = runner.export_all(tmp_path / "results")
    assert exported["raw_csv"].exists()
    assert exported["summary_csv"].exists()
    assert exported["summary_json"].exists()

    summary_json = json.loads(exported["summary_json"].read_text(encoding="utf-8"))
    assert summary_json["timer_source"] == "time.perf_counter_ns"
    assert summary_json["total_successful_handshakes"] == 8
    assert summary_json["total_failed_attempts"] == 0
    assert len(summary_json["results"]) == 4


def test_benchmark_runner_never_hides_failed_attempts_and_isolates_active_relay(tmp_path) -> None:
    # Start an unrelated active RelayServer simulating an ongoing chat server
    active_chat_relay = RelayServer(
        "127.0.0.1",
        0,
        1024 * 1024,
        4096,
        tmp_path / "active-chat",
        mode="secure",
        key_exchange="ecdh",
    )
    active_chat_relay.start()

    injected_once = {"triggered": False}

    def fault_injector(alg: str, trial_idx: int, attempt_num: int) -> None:
        if alg == "ecdh" and trial_idx == 1 and attempt_num == 1 and not injected_once["triggered"]:
            injected_once["triggered"] = True
            raise RuntimeError("Simulated transient socket handshake fault")

    try:
        runner = KeyExchangeBenchmarkRunner(
            algorithms=("ecdh",),
            iterations=2,
            max_retries_per_trial=1,
            trial_hook=fault_injector,
        )
        records = runner.run()
        # Trial 1 attempt 1 failed (kept in log!) + Trial 1 attempt 2 succeeded + Trial 2 attempt 1 succeeded = 3 rows
        assert len(records) == 3
        failed_rows = [r for r in records if r.status == "failed"]
        ok_rows = [r for r in records if r.status == "ok"]
        assert len(failed_rows) == 1
        assert "Simulated transient socket handshake fault" in failed_rows[0].error
        assert len(ok_rows) == 2

        exported = runner.export_all(tmp_path / "fault-results")
        with exported["raw_csv"].open("r", encoding="utf-8", newline="") as handle:
            csv_rows = list(csv.DictReader(handle))
        assert len(csv_rows) == 3
        assert any(r["status"] == "failed" for r in csv_rows)

        summary = runner.summarize()[0]
        assert summary["sample_count"] == 2
        assert summary["failed_attempts"] == 1
        assert summary["retry_count"] == 1
    finally:
        active_chat_relay.stop()
