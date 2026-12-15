"""CLI runner for 4x10 independent key-exchange handshake benchmarks (Day 8)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = REPO_ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from shared.crypto import (  # noqa: E402
    SUPPORTED_KEY_EXCHANGE_METHODS,
    KeyExchangeBenchmarkRunner,
)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Execute independent TCP key-exchange benchmarks using time.perf_counter_ns()"
    )
    parser.add_argument(
        "--algorithms",
        nargs="+",
        choices=list(SUPPORTED_KEY_EXCHANGE_METHODS),
        default=list(SUPPORTED_KEY_EXCHANGE_METHODS),
        help="Key exchange algorithms to benchmark (default: all 4)",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=10,
        help="Independent fresh handshakes per algorithm (default: 10)",
    )
    parser.add_argument(
        "--output-dir",
        default=str(REPO_ROOT / "results"),
        help="Output directory for benchmark_raw.csv, benchmark_summary.csv, benchmark_summary.json",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=1,
        help="Max retry attempts if a trial fails (all failed attempts remain visible in raw CSV)",
    )
    parser.add_argument("--json", action="store_true", help="Print summary JSON to stdout")
    args = parser.parse_args()

    runner = KeyExchangeBenchmarkRunner(
        algorithms=args.algorithms,
        iterations=args.iterations,
        max_retries_per_trial=args.max_retries,
    )
    records = runner.run()
    exported = runner.export_all(args.output_dir)
    summary = runner.summarize()

    ok_total = sum(1 for r in records if r.status == "ok")
    fail_total = sum(1 for r in records if r.status != "ok")

    if args.json:
        print(
            json.dumps(
                {
                    "ok_handshakes": ok_total,
                    "failed_attempts": fail_total,
                    "files": {k: str(v) for k, v in exported.items()},
                    "results": summary,
                },
                indent=2,
            )
        )
        return

    print(
        f"Completed {ok_total} successful independent handshakes "
        f"(failed_attempts={fail_total}) across {len(args.algorithms)} methods:\n"
    )
    header = (
        f"{'Method':<12} {'N':>3} {'Fail':>4} {'SrvKey(ms)':>11} {'CliKey(ms)':>11} "
        f"{'TotKey(ms)':>11} {'Exch+RTT(ms)':>13} {'Frame(B)':>9} {'EstWire(B)':>11}"
    )
    print(header)
    print("-" * len(header))
    for row in summary:
        print(
            f"{row['method']:<12} {row['sample_count']:>3} {row['failed_attempts']:>4} "
            f"{row['avg_server_key_generation_ms']:>11.4f} {row['avg_client_key_generation_ms']:>11.4f} "
            f"{row['avg_key_generation_ms']:>11.4f} {row['avg_key_exchange_ms']:>13.4f} "
            f"{row['avg_network_bytes']:>9.1f} {row['avg_estimated_wireshark_bytes']:>11.1f}"
        )
    print(f"\nSaved raw & summary files to: {Path(args.output_dir).resolve()}")


if __name__ == "__main__":
    main()
