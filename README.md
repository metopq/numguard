# NumGuard v0.2.0

**Embeddings think `$4.2M` and `$4.2B` are 99% similar. Standard tolerance misses `99.9%` vs `99.99%` SLA uptime.**
**NumGuard catches numeric hallucinations, unit swaps, sign inversions, SLA mismatches, and broken math in `< 1ms` — zero LLM calls, zero dependencies, SARIF & MCP ready.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](pyproject.toml)
[![MCP Ready](https://img.shields.io/badge/MCP-Server%20Included-purple.svg)](numguard/mcp_server.py)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](numguard/core.py)

---

## Enterprise Benchmark Results (40 Cases, 6 Domains)

Run `numguard bench -v` locally — no API keys, runs in **2.46 ms total**:

| Domain | Cases | Accuracy | What Is Tested |
| :--- | :---: | :---: | :--- |
| **Finance & SEC Filings** | 10 | 100% | `$M/$B/$T` swaps, `($14.5M)` sign flips, `bps → %`, 3-quarter sums, EBITDA margins, EPS |
| **SaaS & Revenue Ops** | 8 | 100% | ARR from MRR, net new ARR, ACV division, NRR/churn, `K/M` seat swaps, hallucinated multiples |
| **Healthcare & Clinical** | 7 | 100% | 10x overdose (`25 mg → 250 mg`), `mcg/mg/g/kg` & `ml/L` conversions, `mg` vs `ml` dimension mismatches |
| **Cloud FinOps & SRE** | 6 | 100% | Per-node GPU spend, `GB/TB` swaps, `ms/s` latency swaps, strict SLA "nines" (`99.9%` vs `99.99%`) |
| **Legal & Procurement** | 6 | 100% | `EUR/GBP/USD/INR` currency swaps, `lakh/crore` equivalence, multi-year TCV, penalty caps |
| **AI Agents & Reasoning** | 3 | 100% | Two-item averages, three-item sums, rounding tolerance boundaries |

**Totals:** `40/40 (100.0%)` | Precision `100.0%` | Recall `100.0%` | F1 `100.0%` | **Avg `0.06 ms` / P95 `0.10 ms`**

---

## Violation Taxonomy & Self-Healing Suggestions

| Violation | Example | Severity | Suggested Fix |
| :--- | :--- | :--- | :--- |
| `UNIT_SCALE_SWAP` | `$4.2B → $4.2M`, `500 mg → 500 g`, `4.8 GB → 4.8 TB` | `CRITICAL` | Auto-returns source token (`$4.2B`) |
| `SIGN_INVERSION` | `($14.5M) → +$14.5M`, `-$38.4M → $38.4M` | `CRITICAL` | Auto-returns signed source token |
| `UNIT_DIMENSION_MISMATCH` | `100 mg → 100 ml` | `CRITICAL` | Auto-returns source unit (`100 mg`) |
| `CURRENCY_MISMATCH` | `€18.5M → $18.5M`, `£5M → $5M` | `HIGH` | Auto-returns source currency (`€18.5M`) |
| `PERCENT_VALUE_CONFUSION` | `64.2% → $64.2M` | `HIGH` | Auto-returns source token (`64.2%`) |
| `UNGROUNDED_NUMBER` | `14.5x ARR`, `250 mg`, `99.99%` SLA | `HIGH` | Flagged / redacted |

---

## Quickstart

```bash
pip install -e .
```

### 1. Python Verification & Auto-Audit

```python
from numguard import verify

report = verify(
    output="In Q3 2026, revenue was $4.2 million with $14.5M operating profit.",
    sources="Q3 2026 revenue reached $4.2 billion; operating income was ($14.5M).",
)
print(report.passed)         # False
print(report.latency_ms)     # ~0.1 ms
print(report.to_markdown())  # Human-readable table with suggested fixes
print(report.to_audit_json()) # SOC 2 / EU AI Act Art. 14 SHA-256 audit envelope
print(report.to_sarif())     # SARIF 2.1.0 for GitHub Code Scanning
```

### 2. RAG Provenance & Chat Message Adapters

```python
from numguard import verify_rag_chunks, verify_messages

chunks = [
    {"id": "sec_10q_p4", "text": "Q3 revenue was $4.2 billion."},
    {"id": "sec_10q_p9", "text": "Cash balance was $850 million."},
]
report = verify_rag_chunks("Revenue was $4.2 billion.", chunks)
print(report.claims[0].matched_source_id)  # "sec_10q_p4"

# Works directly on OpenAI / Anthropic style message lists
report = verify_messages([
    {"role": "tool", "content": "ARR is $45M with 118% NRR."},
    {"role": "assistant", "content": "ARR is $45M and NRR is 118%."},
])
```

### 3. Drop-In Agent Guardrail (`@guard`)

```python
from numguard import guard

@guard(sources_arg="context", on_fail="redact")  # or "raise" / "flag"
def summarize_earnings(*, context: str) -> str:
    return call_llm(context)
```

### 4. CLI: Benchmark, Check, Batch JSONL Audit & SARIF

```bash
# Run the 40-case multi-domain benchmark
numguard bench -v

# Check a single pair and emit GitHub Code Scanning SARIF 2.1.0
numguard check --source sec_10q.txt --output summary.txt --format sarif > results.sarif

# Emit a SHA-256 compliance audit log
numguard check --source sec_10q.txt --output summary.txt --format audit

# Batch-audit an entire JSONL eval dataset
numguard audit --input eval_outputs.jsonl
```

### 5. Built-In MCP Server (Claude Code, Codex CLI, Gemini CLI, Cursor)

```json
{
  "mcpServers": {
    "numguard": {
      "command": "python3",
      "args": ["-m", "numguard.mcp_server"]
    }
  }
}
```

---

## License

MIT License — © 2026 Md Rashid Equbal (`metopq`).
