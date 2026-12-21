# NumGuard

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#architectural-invariants)
[![Benchmark: 40/40](https://img.shields.io/badge/benchmark-40%2F40%20(100%25%20F1)-brightgreen.svg)](#verified-benchmark-performance)
[![MCP Server](https://img.shields.io/badge/MCP-stdio%20server-purple.svg)](#built-in-mcp-server)
[![CI: Passing](https://img.shields.io/badge/CI-Python%203.10%20%7C%203.11%20%7C%203.12-brightgreen.svg)](https://github.com/metopq/numguard/actions)

**Deterministic, Zero-Dependency Numeric & Arithmetic Grounding Verifier for Enterprise AI, Finance, RAG, and Agent Pipelines.**

`NumGuard` catches fabricated metrics, scale hallucinations (`$4.2M` vs. `$4.2B`), sign inversions (`+12%` vs. `-12%`), unit mismatches, rounding drift, and broken arithmetic derivations **before** LLM outputs reach executives, customers, or downstream APIs—running offline in **`0.06 ms` avg / `0.10 ms` p95**.

---

## Executive Thesis

Semantic NLI evaluators and LLM-as-a-judge checks regularly *miss* numeric errors because `$1.4B` and `$14B` share identical surrounding syntax. In financial research, healthcare billing, SaaS reporting, and legal memos, **one wrong digit invalidates the entire artifact**.

`NumGuard` solves numeric grounding as a **deterministic symbolic verification problem** rather than asking another probabilistic model to guess:

- **100.0% F1** on the bundled **40-case adversarial benchmark** (`0` false positives, `0` false negatives).
- **Sub-millisecond execution** (`0.06 ms` avg, `0.10 ms` p95) — cheap enough to run on every streaming sentence and CI job.
- **Zero external dependencies** — Python stdlib only, air-gap safe, zero outbound calls, zero token cost.

---

## Architectural Invariants

1. **Zero Supply-Chain Surface:** Strictly Python standard library (`dependencies = []`).
2. **Deterministic Auditability:** Every `VerificationReport` carries a reproducible `_sha256_short` digest over normalized sources and claims.
3. **Non-Metric Noise Filtering:** `_is_non_metric_token` avoids false positives on years, section numbers, citations, and formatting tokens.
4. **Derived Arithmetic Awareness:** `_build_derived_index` validates not only verbatim source numbers, but also exact sums, differences, ratios, and percentage changes derived from source values.
5. **Fail-Closed Gate:** `guard(...)` raises `NumGuardError` on policy-violating claims so unsafe outputs never silently pass production pipelines.

---

## Verification Pipeline Architecture

```mermaid
flowchart LR
    Src["Source Documents / RAG Chunks\n(verify_rag_chunks / verify_messages)"] --> Norm["Source Normalizer\n(_normalize_sources)"]
    Norm --> ExtractSrc["Numeric & Unit Extractor\n(extract_numbers)"]
    ExtractSrc --> Derived["Derived Arithmetic Index\n(_build_derived_index:\nsums, deltas, ratios, %)"]
    Claim["LLM Draft Response"] --> ExtractClaim["Claim Extractor\n(extract_numbers)"]
    ExtractClaim --> Match["Relative Tolerance Matcher\n(_rel_close)"]
    Derived --> Match
    Match --> Classify["Violation Classifier\n(_classify_violation:\nViolationType + Severity)"]
    Classify --> Report["VerificationReport\n(JSON / Digest / guard())"]
    Classify --> MCP["Stdio MCP Server\n(numguard/mcp_server.py)"]
```

---

## Formal Verification Model

### 1. Relative Tolerance Grounding (`_rel_close`)

Given an extracted claim value $\hat{x}$ and a candidate source or derived value $x \in \mathcal{S} \cup \mathcal{D}$ with relative tolerance $\epsilon$:

$$\frac{|\hat{x} - x|}{\max(|x|, |\hat{x}|, 10^{-12})} \le \epsilon$$

Values passing relative tolerance with matching unit/scale/sign polarity are marked grounded.

### 2. Derived Arithmetic Closure ($\mathcal{D}$)

Before rejecting a claim number that does not appear verbatim in the source text, `_build_derived_index` computes pairwise derived quantities from source metrics $a, b \in \mathcal{S}$:

- **Additive:** $a + b$ and $a - b$
- **Relative Change:** $\frac{b - a}{a} \times 100\%$
- **Multiplicative / Ratio:** $a / b$ and $a \times b$ (where dimensionally consistent)

This distinguishes legitimate analytical synthesis (e.g., reporting a calculated `25%` YoY increase from `$80M` to `$100M`) from true hallucinations.

### 3. Violation Taxonomy (`ViolationType` & `Severity`)

| Failure Mode | Example (Source → Claim) | Risk Impact |
| :--- | :--- | :--- |
| **Fabricated Metric** | Source has no revenue → `"$42M revenue"` | Unsourced executive claim |
| **Scale Mismatch** | `"$4.2M"` → `"$4.2B"` | 1,000x financial misstatement |
| **Sign Inversion** | `"-8.3%"` → `"+8.3%"` | Reverses loss into profit |
| **Unit Mismatch** | `"45 ms"` → `"45 s"` | 1,000x SLA/latency error |
| **Arithmetic Drift** | `$80M → $100M` → `"+35% YoY"` | Broken math inside narrative |

---

## Verified Benchmark Performance

| Metric | Result |
| :--- | :--- |
| Benchmark Cases | `40` adversarial cases |
| F1 Score | **`100.0%`** (`40/40`) |
| Average Latency | **`0.06 ms`** |
| p95 Latency | **`0.10 ms`** |
| External Dependencies | **`0`** |

Run locally via `numguard.cli` (`_run_bench`).

---

## Installation

```bash
git clone https://github.com/metopq/numguard.git
cd numguard
pip install -e .
```

Requires **Python 3.10+**. Zero third-party dependencies.

---

## Python SDK & Adapter Reference

### Core (`numguard.core`)

- `verify(claim_text, sources, ...) -> VerificationReport` — Full numeric audit returning grounded claims, `Violation` list, and SHA-256 digest.
- `guard(claim_text, sources, ...) -> VerificationReport` — Fail-closed wrapper raising `NumGuardError` on blocking violations.
- `extract_numbers(text) -> list[ExtractedNumber]` — Structured number/unit/scale/sign parser.
- Data models: `ViolationType`, `Severity`, `NumGuardError`, `ExtractedNumber`, `Violation`, `ClaimResult`, `VerificationReport`.

### Integration Adapters (`numguard.adapters`)

- `verify_rag_chunks(answer, chunks, ...)` — Grounds LLM answers directly against retrieved RAG chunk lists.
- `verify_messages(messages, ...)` — Audits multi-turn chat transcripts for hallucinated numeric claims.
- `audit_jsonl(path, ...)` — Batch-audits offline evaluation or production JSONL logs.

### Quick Example

```python
from numguard.core import verify, guard

source = "Q3 revenue rose from $80.0M to $100.0M, while gross margin fell 2.0%."
draft_ok = "Revenue grew 25.0% to $100.0M in Q3."
draft_bad = "Revenue grew 40.0% to $100.0B in Q3."

print(verify(draft_ok, source))
guard(draft_bad, source)  # raises NumGuardError
```

---

## Built-In MCP Server

Run `numguard/mcp_server.py` as a stdio JSON-RPC server so AI agents self-verify numeric claims before emitting final responses:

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

## Regulatory & Compliance Alignment

| Requirement | Standard | How NumGuard Helps |
| :--- | :--- | :--- |
| Financial Accuracy & Integrity | `SOC 2 PI1.3`, `SOX ITGC` | Deterministic numeric & arithmetic verification |
| AI Accuracy & Robustness | `EU AI Act Art. 15`, `NIST AI RMF MS2` | Reproducible `100%` F1 grounding gate |
| Audit Trail & Record-Keeping | `EU AI Act Art. 12`, `ISO 27001 A.8.15` | `_sha256_short` digest on every report |

---

## Related Enterprise AI Repositories

Pair `NumGuard` with the 5-repo Enterprise AI Governance Suite under `metopq`:
[`agent-passport`](https://github.com/metopq/agent-passport) · [`a2a-guard`](https://github.com/metopq/a2a-guard) · [`shadow-ai-scan`](https://github.com/metopq/shadow-ai-scan) · [`cost-per-outcome`](https://github.com/metopq/cost-per-outcome) · [`eval-gate`](https://github.com/metopq/eval-gate) · [`enterprise-ai-50`](https://github.com/metopq/enterprise-ai-50)

## License

MIT © 2026 Rashid ([metopq](https://github.com/metopq)).
