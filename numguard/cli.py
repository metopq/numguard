"""Command-line interface and 40-case multi-domain enterprise benchmark for NumGuard."""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

from numguard.adapters import audit_jsonl
from numguard.core import verify

BENCHMARK_PATH = Path(__file__).parent / "data" / "benchmark_cases.json"


def _load_benchmarks() -> list[dict]:
    return json.loads(BENCHMARK_PATH.read_text(encoding="utf-8"))


def _run_bench(*, verbose: bool = False) -> int:
    cases = _load_benchmarks()
    print(f"NumGuard v0.2.0 Enterprise Benchmark ({len(cases)} Cases, Zero LLM Calls)\n")

    if verbose:
        print(f"{'ID':<10} {'Domain':<20} {'Exp':<5} {'Act':<5} {'Latency':<9} {'Detail'}")
        print("-" * 96)

    tp = tn = fp = fn = 0
    latencies: list[float] = []
    by_domain: dict[str, list[bool]] = defaultdict(list)

    for case in cases:
        report = verify(case["output"], case["source"])
        latencies.append(report.latency_ms)
        expect_pass = bool(case["expect_pass"])
        actual_pass = report.passed
        correct = actual_pass == expect_pass
        by_domain[case["domain"]].append(correct)

        # Positive class = detecting a hallucination / failure (expect_pass == False)
        if not expect_pass and not actual_pass:
            tp += 1
        elif expect_pass and actual_pass:
            tn += 1
        elif expect_pass and not actual_pass:
            fp += 1
        else:
            fn += 1

        if verbose or not correct:
            v_str = ", ".join(v.violation_type.value for v in report.violations) or "Clean"
            mark = "OK" if correct else "MISS"
            print(
                f"{case['id']:<10} {case['domain']:<20} "
                f"{'PASS' if expect_pass else 'FAIL':<5} "
                f"{'PASS' if actual_pass else 'FAIL':<5} "
                f"{report.latency_ms:>5.2f} ms  [{mark}] {v_str}"
            )

    total = len(cases)
    correct_total = tp + tn
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    avg_ms = sum(latencies) / total
    p95_ms = sorted(latencies)[int(total * 0.95)]

    print("\nDomain Breakdown:")
    for domain, flags in by_domain.items():
        acc = sum(flags) / len(flags) * 100
        print(f"  - {domain:<20} {sum(flags)}/{len(flags)} ({acc:.0f}%)")

    print("\n" + "-" * 72)
    print(
        f"Accuracy:  {correct_total}/{total} ({correct_total / total * 100:.1f}%) | "
        f"Precision: {precision * 100:.1f}% | Recall: {recall * 100:.1f}% | F1: {f1 * 100:.1f}%"
    )
    print(
        f"Latency:   avg {avg_ms:.2f} ms | p95 {p95_ms:.2f} ms | total {sum(latencies):.2f} ms"
    )
    print("-" * 72)
    return 0 if correct_total == total else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="numguard",
        description="Deterministic numeric, unit & arithmetic grounding verifier for AI agents and RAG.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    check_p = sub.add_parser("check", help="Verify an LLM output against source text/files.")
    check_p.add_argument("--source", required=True, help="Source text or path to source file.")
    check_p.add_argument("--output", required=True, help="LLM output text or path to output file.")
    check_p.add_argument("--tolerance", type=float, default=0.01, help="Relative rounding tolerance (default 0.01).")
    check_p.add_argument("--no-derived", action="store_true", help="Disable derived arithmetic matching.")
    check_p.add_argument(
        "--format",
        choices=["markdown", "json", "audit", "sarif"],
        default="markdown",
    )

    bench_p = sub.add_parser("bench", help="Run the 40-case multi-domain enterprise benchmark.")
    bench_p.add_argument("-v", "--verbose", action="store_true", help="Print every benchmark case.")

    audit_p = sub.add_parser("audit", help="Batch-audit a JSONL file of source/output pairs.")
    audit_p.add_argument("--input", required=True, help="Path to JSONL evaluation file.")
    audit_p.add_argument("--source-field", default="source")
    audit_p.add_argument("--output-field", default="output")
    audit_p.add_argument("--tolerance", type=float, default=0.01)

    args = parser.parse_args(argv)

    if args.command == "bench":
        return _run_bench(verbose=args.verbose)

    if args.command == "audit":
        summary = audit_jsonl(
            args.input,
            source_field=args.source_field,
            output_field=args.output_field,
            tolerance=args.tolerance,
        )
        print(json.dumps(summary, indent=2))
        return 0 if summary["failed"] == 0 else 1

    src_path = Path(args.source)
    out_path = Path(args.output)
    source_text = src_path.read_text(encoding="utf-8") if src_path.exists() else args.source
    output_text = out_path.read_text(encoding="utf-8") if out_path.exists() else args.output

    report = verify(
        output_text,
        source_text,
        tolerance=args.tolerance,
        allow_derived=not args.no_derived,
    )
    if args.format == "json":
        print(report.to_json())
    elif args.format == "audit":
        print(report.to_audit_json())
    elif args.format == "sarif":
        print(report.to_sarif(artifact_uri=str(out_path if out_path.exists() else "agent_output.txt")))
    else:
        print(report.to_markdown())
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
