"""Independent multi-trial key exchange benchmark runner with failure transparency.

Executes N fresh, isolated TCP handshakes per key-exchange algorithm using
time.perf_counter_ns() via Stopwatch, separating server and client key generation
timings, measuring RTT-inclusive handshake duration and application frame wire bytes,
estimating TCP/IP/Ethernet Wireshark packet overhead, and transparently recording
any failed attempts or retries without disrupting active chat connections.
"""

from __future__ import annotations

import contextlib
import csv
import importlib.util
import io
import json
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

from .key_exchange import SUPPORTED_KEY_EXCHANGE_METHODS
from .metrics import Stopwatch

if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    REPO_ROOT = Path(sys._MEIPASS)
    SOURCE_ROOT = REPO_ROOT
    CLIENT_APP_ROOT = REPO_ROOT
else:
    REPO_ROOT = Path(__file__).resolve().parents[3]
    SOURCE_ROOT = REPO_ROOT / "src"
    CLIENT_APP_ROOT = SOURCE_ROOT / "clients" / "client-app"

# Standard Ethernet (14 B) + IPv4 (20 B) + TCP (20 B) header size per packet on wire.
# A complete session setup exchanges:
#   TCP 3-way handshake (3 packets) +
#   5 framed protocol messages (register, registered, server_public_key, key_exchange, key_exchange_complete) +
#   TCP ACKs (~5 packets) + TCP FIN teardown (4 packets)
# During the 3 key-exchange frames themselves (server_public_key, key_exchange, key_exchange_complete),
# at least 3 data segments + 3 TCP ACK segments traverse the interface (~6 * 54 = 324 B L2-L4 headers).
HANDSHAKE_L2_L4_HEADER_BYTES = 54
ESTIMATED_KEY_EXCHANGE_TCP_PACKETS = 6


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_client_core_cls() -> Any:
    try:
        from application.client_core import ClientCore

        return ClientCore
    except ImportError:
        pass
    for entry in (str(CLIENT_APP_ROOT), str(SOURCE_ROOT)):
        if entry not in sys.path:
            sys.path.insert(0, entry)
    core_path = CLIENT_APP_ROOT / "application" / "client_core.py"
    spec = importlib.util.spec_from_file_location("cryptology_bench_client_core", core_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load ClientCore from {core_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.ClientCore


def _load_relay_server_cls() -> Any:
    if str(SOURCE_ROOT) not in sys.path:
        sys.path.insert(0, str(SOURCE_ROOT))
    from server.relay import RelayServer

    return RelayServer


def estimate_wireshark_handshake_bytes(application_frame_bytes: int) -> int:
    """Estimate total L2-L4 Wireshark wire bytes for the 3 key-exchange frames + TCP ACKs."""
    if application_frame_bytes <= 0:
        return 0
    return application_frame_bytes + (
        ESTIMATED_KEY_EXCHANGE_TCP_PACKETS * HANDSHAKE_L2_L4_HEADER_BYTES
    )


@dataclass(frozen=True)
class BenchmarkTrialRecord:
    """Single handshake trial record (successful or failed — failures are never hidden)."""

    method: str
    trial_index: int
    attempt_number: int
    status: str  # "ok" | "failed"
    client_id: str
    server_key_generation_ms: float
    client_key_generation_ms: float
    total_key_generation_ms: float
    key_exchange_ms: float
    server_exchange_ms: float
    bytes_sent: int
    bytes_received: int
    network_bytes: int
    estimated_wireshark_bytes: int
    rtt_included: bool = True
    error: str = ""
    timestamp_utc: str = field(default_factory=_utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "trial_index": self.trial_index,
            "attempt_number": self.attempt_number,
            "status": self.status,
            "client_id": self.client_id,
            "server_key_generation_ms": round(self.server_key_generation_ms, 4),
            "client_key_generation_ms": round(self.client_key_generation_ms, 4),
            "total_key_generation_ms": round(self.total_key_generation_ms, 4),
            "key_exchange_ms": round(self.key_exchange_ms, 4),
            "server_exchange_ms": round(self.server_exchange_ms, 4),
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "network_bytes": self.network_bytes,
            "estimated_wireshark_bytes": self.estimated_wireshark_bytes,
            "rtt_included": self.rtt_included,
            "error": self.error,
            "timestamp_utc": self.timestamp_utc,
        }


class KeyExchangeBenchmarkRunner:
    """Runs isolated, fresh TCP handshake benchmarks across all 4 key-exchange methods."""

    RAW_CSV_FIELDS = (
        "method",
        "trial_index",
        "attempt_number",
        "status",
        "client_id",
        "server_key_generation_ms",
        "client_key_generation_ms",
        "total_key_generation_ms",
        "key_exchange_ms",
        "server_exchange_ms",
        "bytes_sent",
        "bytes_received",
        "network_bytes",
        "estimated_wireshark_bytes",
        "rtt_included",
        "error",
        "timestamp_utc",
    )

    SUMMARY_CSV_FIELDS = (
        "method",
        "sample_count",
        "failed_attempts",
        "retry_count",
        "avg_server_key_generation_ms",
        "avg_client_key_generation_ms",
        "avg_key_generation_ms",
        "avg_key_exchange_ms",
        "min_key_exchange_ms",
        "max_key_exchange_ms",
        "avg_bytes_sent",
        "avg_bytes_received",
        "avg_network_bytes",
        "avg_estimated_wireshark_bytes",
        "rtt_included",
    )

    def __init__(
        self,
        *,
        algorithms: Sequence[str] | None = None,
        iterations: int = 10,
        max_retries_per_trial: int = 1,
        benchmark_client_id: str = "client-a",
        trial_hook: Callable[[str, int, int], None] | None = None,
    ) -> None:
        selected = list(algorithms) if algorithms is not None else list(SUPPORTED_KEY_EXCHANGE_METHODS)
        if not selected:
            raise ValueError("At least one key-exchange algorithm must be specified.")
        for alg in selected:
            if alg not in SUPPORTED_KEY_EXCHANGE_METHODS:
                raise ValueError(f"Unsupported benchmark algorithm: {alg}")
        if iterations < 1:
            raise ValueError("iterations must be >= 1.")
        if max_retries_per_trial < 0:
            raise ValueError("max_retries_per_trial must be >= 0.")
        if benchmark_client_id not in {"client-a", "client-b"}:
            raise ValueError("benchmark_client_id must be 'client-a' or 'client-b'.")

        self.algorithms = tuple(selected)
        self.iterations = iterations
        self.max_retries_per_trial = max_retries_per_trial
        self.benchmark_client_id = benchmark_client_id
        self._trial_hook = trial_hook
        self._records: list[BenchmarkTrialRecord] = []

    @property
    def records(self) -> list[BenchmarkTrialRecord]:
        return list(self._records)

    def run(self) -> list[BenchmarkTrialRecord]:
        """Execute all configured benchmark trials on fresh isolated ephemeral servers."""
        self._records.clear()
        RelayServer = _load_relay_server_cls()
        ClientCore = _load_client_core_cls()
        sink = io.StringIO()

        with contextlib.redirect_stdout(sink), tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            for alg in self.algorithms:
                for trial_idx in range(1, self.iterations + 1):
                    attempt = 0
                    while True:
                        attempt += 1
                        record = self._execute_single_fresh_handshake(
                            RelayServer,
                            ClientCore,
                            tmp_path,
                            alg,
                            trial_idx,
                            attempt,
                        )
                        self._records.append(record)
                        if record.status == "ok" or attempt > self.max_retries_per_trial:
                            break
        return self.records

    def _execute_single_fresh_handshake(
        self,
        RelayServer: Any,
        ClientCore: Any,
        tmp_path: Path,
        algorithm: str,
        trial_index: int,
        attempt_number: int,
    ) -> BenchmarkTrialRecord:
        relay = None
        client = None
        trial_tag = f"{algorithm}-t{trial_index}-a{attempt_number}"
        try:
            if self._trial_hook is not None:
                self._trial_hook(algorithm, trial_index, attempt_number)

            # Fresh server per trial guarantees independent server keygen (critical for RSA-2048).
            relay = RelayServer(
                "127.0.0.1",
                0,
                5 * 1024 * 1024,
                4096,
                tmp_path / f"recv-{trial_tag}",
                mode="secure",
                key_exchange=algorithm,
            )
            relay.start()
            fp = relay.identity_fingerprint()

            settings = {
                "node": {
                    "role": "client",
                    "client_id": self.benchmark_client_id,
                    "server_host": "127.0.0.1",
                    "server_port": relay.port,
                },
                "transfer": {
                    "max_file_size_bytes": 5 * 1024 * 1024,
                    "chunk_size_bytes": 4096,
                },
            }
            client = ClientCore(
                settings,
                "secure",
                str(tmp_path / f"dl-{trial_tag}"),
                key_exchange=algorithm,
                pinned_server_fingerprint=fp,
                silent=True,
            )
            client.connect()

            # Wait briefly for server handler thread to commit handshake metrics
            deadline = time.monotonic() + 1.0
            srv_metric = relay.get_handshake_metrics(self.benchmark_client_id)
            while srv_metric is None and time.monotonic() < deadline:
                time.sleep(0.002)
                srv_metric = relay.get_handshake_metrics(self.benchmark_client_id)

            cli_metric = client.last_handshake_metrics
            if cli_metric is None or srv_metric is None:
                raise RuntimeError("Missing handshake metrics from client or server.")

            srv_keygen = srv_metric.key_generation_ms
            cli_keygen = cli_metric.key_generation_ms
            net_bytes = cli_metric.network_bytes or (cli_metric.bytes_sent + cli_metric.bytes_received)

            return BenchmarkTrialRecord(
                method=algorithm,
                trial_index=trial_index,
                attempt_number=attempt_number,
                status="ok",
                client_id=self.benchmark_client_id,
                server_key_generation_ms=srv_keygen,
                client_key_generation_ms=cli_keygen,
                total_key_generation_ms=srv_keygen + cli_keygen,
                key_exchange_ms=cli_metric.key_exchange_ms,
                server_exchange_ms=srv_metric.key_exchange_ms,
                bytes_sent=cli_metric.bytes_sent,
                bytes_received=cli_metric.bytes_received,
                network_bytes=net_bytes,
                estimated_wireshark_bytes=estimate_wireshark_handshake_bytes(net_bytes),
                rtt_included=True,
                error="",
            )
        except Exception as exc:
            return BenchmarkTrialRecord(
                method=algorithm,
                trial_index=trial_index,
                attempt_number=attempt_number,
                status="failed",
                client_id=self.benchmark_client_id,
                server_key_generation_ms=0.0,
                client_key_generation_ms=0.0,
                total_key_generation_ms=0.0,
                key_exchange_ms=0.0,
                server_exchange_ms=0.0,
                bytes_sent=0,
                bytes_received=0,
                network_bytes=0,
                estimated_wireshark_bytes=0,
                rtt_included=True,
                error=str(exc),
            )
        finally:
            if client is not None:
                client.close()
            if relay is not None:
                relay.stop()

    def summarize(self) -> list[dict[str, Any]]:
        """Compute per-algorithm averages across successful trials while reporting failed/retry counts."""
        summaries: list[dict[str, Any]] = []
        for alg in self.algorithms:
            alg_records = [r for r in self._records if r.method == alg]
            ok_records = [r for r in alg_records if r.status == "ok"]
            failed_records = [r for r in alg_records if r.status != "ok"]
            retry_count = sum(1 for r in alg_records if r.attempt_number > 1)
            count = len(ok_records)

            if count == 0:
                summaries.append({
                    "method": alg,
                    "sample_count": 0,
                    "failed_attempts": len(failed_records),
                    "retry_count": retry_count,
                    "avg_server_key_generation_ms": 0.0,
                    "avg_client_key_generation_ms": 0.0,
                    "avg_key_generation_ms": 0.0,
                    "avg_key_exchange_ms": 0.0,
                    "min_key_exchange_ms": 0.0,
                    "max_key_exchange_ms": 0.0,
                    "avg_bytes_sent": 0.0,
                    "avg_bytes_received": 0.0,
                    "avg_network_bytes": 0.0,
                    "avg_estimated_wireshark_bytes": 0.0,
                    "rtt_included": True,
                })
                continue

            ex_times = [r.key_exchange_ms for r in ok_records]
            avg_srv_kg = sum(r.server_key_generation_ms for r in ok_records) / count
            avg_cli_kg = sum(r.client_key_generation_ms for r in ok_records) / count
            avg_tot_kg = sum(r.total_key_generation_ms for r in ok_records) / count

            summaries.append({
                "method": alg,
                "sample_count": count,
                "failed_attempts": len(failed_records),
                "retry_count": retry_count,
                "avg_server_key_generation_ms": round(avg_srv_kg, 4),
                "avg_client_key_generation_ms": round(avg_cli_kg, 4),
                "avg_key_generation_ms": round(avg_tot_kg, 4),
                "avg_key_exchange_ms": round(sum(ex_times) / count, 4),
                "min_key_exchange_ms": round(min(ex_times), 4),
                "max_key_exchange_ms": round(max(ex_times), 4),
                "avg_bytes_sent": round(sum(r.bytes_sent for r in ok_records) / count, 2),
                "avg_bytes_received": round(sum(r.bytes_received for r in ok_records) / count, 2),
                "avg_network_bytes": round(sum(r.network_bytes for r in ok_records) / count, 2),
                "avg_estimated_wireshark_bytes": round(
                    sum(r.estimated_wireshark_bytes for r in ok_records) / count, 2
                ),
                "rtt_included": True,
            })
        return summaries

    def export_all(self, results_directory: str | Path) -> dict[str, Path]:
        """Export benchmark_raw.csv, benchmark_summary.csv, and benchmark_summary.json."""
        out_dir = Path(results_directory)
        out_dir.mkdir(parents=True, exist_ok=True)

        raw_csv_path = out_dir / "benchmark_raw.csv"
        summary_csv_path = out_dir / "benchmark_summary.csv"
        summary_json_path = out_dir / "benchmark_summary.json"

        with raw_csv_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(self.RAW_CSV_FIELDS))
            writer.writeheader()
            for item in self._records:
                writer.writerow(item.to_dict())

        summary_rows = self.summarize()
        with summary_csv_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(self.SUMMARY_CSV_FIELDS))
            writer.writeheader()
            writer.writerows(summary_rows)

        summary_payload = {
            "generated_at_utc": _utc_now_iso(),
            "timer_source": "time.perf_counter_ns",
            "iterations_per_algorithm": self.iterations,
            "total_recorded_attempts": len(self._records),
            "total_successful_handshakes": sum(1 for r in self._records if r.status == "ok"),
            "total_failed_attempts": sum(1 for r in self._records if r.status != "ok"),
            "exchange_boundary_definition": (
                "Client perf_counter_ns start immediately after 'registered' frame -> "
                "stop immediately after Ed25519 signature + HMAC-SHA256 'key_exchange_complete' verification (TCP RTT included)."
            ),
            "results": summary_rows,
        }
        summary_json_path.write_text(json.dumps(summary_payload, indent=2), encoding="utf-8")

        return {
            "raw_csv": raw_csv_path,
            "summary_csv": summary_csv_path,
            "summary_json": summary_json_path,
        }
