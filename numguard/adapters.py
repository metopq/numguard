"""Zero-dependency adapters for RAG pipelines, chat message arrays, and batch JSONL audits."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from numguard.core import VerificationReport, verify


def verify_rag_chunks(
    output: str,
    chunks: Sequence[Mapping[str, Any]] | Sequence[str],
    *,
    text_key: str = "text",
    id_key: str = "id",
    tolerance: float = 0.01,
    allow_derived: bool = True,
) -> VerificationReport:
    """Verify an LLM response against structured RAG retrieval chunks with provenance IDs."""
    source_map: dict[str, str] = {}
    for idx, chunk in enumerate(chunks):
        if isinstance(chunk, str):
            source_map[f"chunk_{idx}"] = chunk
        else:
            cid = str(chunk.get(id_key, f"chunk_{idx}"))
            source_map[cid] = str(chunk.get(text_key, ""))
    return verify(output, source_map, tolerance=tolerance, allow_derived=allow_derived)


def verify_messages(
    messages: Sequence[Mapping[str, Any]],
    *,
    assistant_content: str | None = None,
    tolerance: float = 0.01,
    allow_derived: bool = True,
) -> VerificationReport:
    """Verify an assistant message against prior tool/system/user messages in OpenAI/Anthropic format."""
    sources: dict[str, str] = {}
    last_assistant = ""
    for i, msg in enumerate(messages):
        role = str(msg.get("role", ""))
        content = msg.get("content", "")
        if isinstance(content, list):
            text = " ".join(
                str(part.get("text", "")) for part in content if isinstance(part, dict)
            )
        else:
            text = str(content)
        if role == "assistant":
            last_assistant = text
        elif role in {"tool", "function", "user", "system"}:
            sources[f"{role}_{i}"] = text
    target = assistant_content if assistant_content is not None else last_assistant
    return verify(target, sources, tolerance=tolerance, allow_derived=allow_derived)


def audit_jsonl(
    jsonl_path: str | Path,
    *,
    source_field: str = "source",
    output_field: str = "output",
    tolerance: float = 0.01,
    allow_derived: bool = True,
) -> dict[str, Any]:
    """Batch-audit a JSONL evaluation dataset of AI outputs against ground-truth sources."""
    path = Path(jsonl_path)
    total = 0
    passed = 0
    failed_records: list[dict[str, Any]] = []
    latencies: list[float] = []

    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            raw = raw.strip()
            if not raw:
                continue
            rec = json.loads(raw)
            report = verify(
                str(rec.get(output_field, "")),
                rec.get(source_field, ""),
                tolerance=tolerance,
                allow_derived=allow_derived,
            )
            total += 1
            latencies.append(report.latency_ms)
            if report.passed:
                passed += 1
            else:
                failed_records.append(
                    {
                        "line": line_no,
                        "id": rec.get("id", f"row_{line_no}"),
                        "grounded_score": round(report.grounded_score, 4),
                        "violations": [v.to_dict() for v in report.violations],
                    }
                )

    avg_ms = sum(latencies) / len(latencies) if latencies else 0.0
    p95_ms = sorted(latencies)[int(len(latencies) * 0.95)] if latencies else 0.0
    return {
        "total_records": total,
        "passed": passed,
        "failed": total - passed,
        "pass_rate": round(passed / total, 4) if total else 1.0,
        "avg_latency_ms": round(avg_ms, 3),
        "p95_latency_ms": round(p95_ms, 3),
        "failures": failed_records,
    }
