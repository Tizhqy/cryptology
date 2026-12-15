"""Measurement infrastructure for key exchange latency and network byte overhead."""

from __future__ import annotations

import csv
import json
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Stopwatch:
    """High-resolution monotonic stopwatch powered by time.perf_counter_ns()."""

    def __init__(self) -> None:
        self._start_ns: int = time.perf_counter_ns()
        self._elapsed_ns: int | None = None

    def __enter__(self) -> Stopwatch:
        self._start_ns = time.perf_counter_ns()
        self._elapsed_ns = None
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()

    def stop(self) -> float:
        """Stop the stopwatch (if running) and return elapsed milliseconds."""
        if self._elapsed_ns is None:
            self._elapsed_ns = time.perf_counter_ns() - self._start_ns
        return self._elapsed_ns / 1_000_000.0

    @property
    def elapsed_ns(self) -> int:
        """Return final elapsed nanoseconds if stopped, or current elapsed ns if running."""
        if self._elapsed_ns is not None:
            return self._elapsed_ns
        return time.perf_counter_ns() - self._start_ns

    @property
    def elapsed_ms(self) -> float:
        """Return final elapsed milliseconds if stopped, or current elapsed time if running."""
        return self.elapsed_ns / 1_000_000.0


@dataclass(frozen=True)
class KeyExchangeMetrics:
    """Single key exchange measurement capturing duration and TCP wire byte counts."""

    method: str
    role: str
    client_id: str
    key_generation_ms: float
    key_exchange_ms: float
    bytes_sent: int
    bytes_received: int
    network_bytes: int | None = None
    timestamp_utc: str = field(default_factory=_utc_now_iso)

    def __post_init__(self) -> None:
        if not self.method:
            raise ValueError("method must not be empty.")
        if self.role not in {"client", "server"}:
            raise ValueError("role must be 'client' or 'server'.")
        if not self.client_id:
            raise ValueError("client_id must not be empty.")
        if self.key_generation_ms < 0 or self.key_exchange_ms < 0:
            raise ValueError("Timing measurements must be non-negative.")
        if self.bytes_sent < 0 or self.bytes_received < 0:
            raise ValueError("Byte measurements must be non-negative.")

        total_bytes = self.bytes_sent + self.bytes_received
        if self.network_bytes is None:
            object.__setattr__(self, "network_bytes", total_bytes)
        elif self.network_bytes != total_bytes:
            raise ValueError(
                f"network_bytes ({self.network_bytes}) must equal "
                f"bytes_sent + bytes_received ({total_bytes})."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize measurement fields for JSON export."""
        assert self.network_bytes is not None
        return {
            "method": self.method,
            "role": self.role,
            "client_id": self.client_id,
            "key_generation_ms": round(self.key_generation_ms, 4),
            "key_exchange_ms": round(self.key_exchange_ms, 4),
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "network_bytes": self.network_bytes,
            "timestamp_utc": self.timestamp_utc,
        }


class KeyExchangeMeasurementRecorder:
    """Thread-safe collector and JSON/CSV exporter for key exchange benchmarks."""

    SUMMARY_FIELDS = (
        "method",
        "role",
        "sample_count",
        "avg_key_generation_ms",
        "avg_key_exchange_ms",
        "min_key_exchange_ms",
        "max_key_exchange_ms",
        "avg_bytes_sent",
        "avg_bytes_received",
        "avg_network_bytes",
        "total_bytes_sent",
        "total_network_bytes",
    )

    def __init__(self) -> None:
        self._records: list[KeyExchangeMetrics] = []
        self._lock = threading.Lock()

    def record(self, metrics: KeyExchangeMetrics) -> None:
        """Append a completed key exchange measurement."""
        if not isinstance(metrics, KeyExchangeMetrics):
            raise TypeError("metrics must be an instance of KeyExchangeMetrics.")
        with self._lock:
            self._records.append(metrics)

    @property
    def records(self) -> list[KeyExchangeMetrics]:
        """Return a snapshot list of all recorded measurements."""
        with self._lock:
            return list(self._records)

    def latest_for_client(self, client_id: str) -> KeyExchangeMetrics | None:
        """Return the most recent measurement for a specific client_id, if any."""
        with self._lock:
            for item in reversed(self._records):
                if item.client_id == client_id:
                    return item
        return None

    def clear(self) -> None:
        """Remove all recorded measurements."""
        with self._lock:
            self._records.clear()

    def summarize(
        self,
        method: str | None = None,
        role: str | None = None,
    ) -> list[dict[str, Any]]:
        """Aggregate recorded measurements grouped by (method, role)."""
        snapshot = self.records
        grouped: dict[tuple[str, str], list[KeyExchangeMetrics]] = {}
        for item in snapshot:
            if method is not None and item.method != method:
                continue
            if role is not None and item.role != role:
                continue
            grouped.setdefault((item.method, item.role), []).append(item)

        summaries: list[dict[str, Any]] = []
        for (group_method, group_role), items in sorted(grouped.items()):
            count = len(items)
            exchange_times = [m.key_exchange_ms for m in items]
            total_sent = sum(m.bytes_sent for m in items)
            total_recv = sum(m.bytes_received for m in items)
            total_net = sum(m.network_bytes or 0 for m in items)
            summaries.append({
                "method": group_method,
                "role": group_role,
                "sample_count": count,
                "avg_key_generation_ms": round(
                    sum(m.key_generation_ms for m in items) / count, 4
                ),
                "avg_key_exchange_ms": round(sum(exchange_times) / count, 4),
                "min_key_exchange_ms": round(min(exchange_times), 4),
                "max_key_exchange_ms": round(max(exchange_times), 4),
                "avg_bytes_sent": round(total_sent / count, 2),
                "avg_bytes_received": round(total_recv / count, 2),
                "avg_network_bytes": round(total_net / count, 2),
                "total_bytes_sent": total_sent,
                "total_network_bytes": total_net,
            })
        return summaries

    def export_raw_json(self, output_path: str | Path) -> Path:
        """Write all raw measurement entries to a UTF-8 JSON file."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = [item.to_dict() for item in self.records]
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return path

    def export_raw_csv(self, output_path: str | Path) -> Path:
        """Write all raw measurement entries to a UTF-8 CSV file."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        fieldnames = [
            "method",
            "role",
            "client_id",
            "key_generation_ms",
            "key_exchange_ms",
            "bytes_sent",
            "bytes_received",
            "network_bytes",
            "timestamp_utc",
        ]
        rows = [item.to_dict() for item in self.records]
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)
        return path

    def export_summary_json(
        self,
        output_path: str | Path,
        method: str | None = None,
        role: str | None = None,
    ) -> Path:
        """Write aggregated summary statistics to a UTF-8 JSON file."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        rows = self.summarize(method=method, role=role)
        path.write_text(json.dumps(rows, indent=2), encoding="utf-8")
        return path

    def export_summary_csv(
        self,
        output_path: str | Path,
        method: str | None = None,
        role: str | None = None,
    ) -> Path:
        """Write aggregated summary statistics to a UTF-8 CSV file."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        rows = self.summarize(method=method, role=role)
        with path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(self.SUMMARY_FIELDS))
            writer.writeheader()
            writer.writerows(rows)
        return path
