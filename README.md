# NumGuard

**Embeddings think `$4.2M` and `$4.2B` are 99% similar.**
**NumGuard catches numeric hallucinations, unit swaps, sign inversions, and broken math in AI outputs in `< 2ms` — zero LLM calls, zero dependencies.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](pyproject.toml)
[![MCP Ready](https://img.shields.io/badge/MCP-Server%20Included-purple.svg)](numguard/mcp_server.py)

---

## Why Enterprises Need NumGuard

Production AI agents in finance, SaaS analytics, healthcare, and legal/procurement fail silently on numbers:
- **Vector embeddings & semantic entropy** cannot distinguish `$4.2M` from `$4.2B`, `($14.5M)` from `+$14.5M`, or `25 mg` from `250 mg`.
- **LLM-as-a-Judge** adds 500ms–2,000ms latency, costs extra tokens per request, and *still* hallucinates arithmetic.

**NumGuard** is a deterministic, pure-Python verification layer that parses, normalizes, and cross-checks every numeric claim (and derived calculation) in an LLM or agent output against your source documents or tool outputs in **under 2 milliseconds**.

### What It Catches

| Failure Mode | Example | Detection |
| :--- | :--- | :--- |
| **Unit / Scale Swap** | Source: `$4.2 billion` → Output: `$4.2 million` | `UNIT_SCALE_SWAP` (`CRITICAL`) |
| **Sign Inversion** | Source: `($14.5M)` net loss → Output: `$14.5M` profit | `SIGN_INVERSION` (`CRITICAL`) |
| **Currency Mismatch** | Source: `€18.5M` → Output: `$18.5M` | `CURRENCY_MISMATCH` (`HIGH`) |
| **Percent / Value Confusion** | Source: `14.2%` margin → Output: `$14.2M` | `PERCENT_VALUE_CONFUSION` (`HIGH`) |
| **Ungrounded / Invented Figures** | Source: `$45M ARR` → Output: `14.5x ARR` | `UNGROUNDED_NUMBER` (`HIGH`) |
| **Valid Derivations (No False Positives)** | `$800M → $1.0B` ⇒ `25% YoY` / `+$200M` / `250 bps = 2.5%` | `PASS` (Grounded) |

---

## 30-Second Quickstart

```bash
pip install -e .
```

### 1. Python Library

```python
from numguard import verify

source = "Q3 2026 revenue reached $4.2 billion; operating income was ($14.5M)."
llm_output = "In Q3 2026, revenue was $4.2 million with $14.5M operating profit."

report = verify(llm_output, source)
print(report.passed)        # False
print(report.latency_ms)    # ~0.4 ms
print(report.to_markdown())
```

### 2. Drop-In Agent Guardrail (`@guard`)

Wrap any OpenAI, Anthropic, Gemini, LangGraph, or CrewAI call with `on_fail="raise"`, `"flag"`, or `"redact"`:

```python
from numguard import guard

@guard(sources_arg="context", on_fail="redact")
def summarize_earnings(*, context: str) -> str:
    return call_llm(context)
```

### 3. Built-In MCP Server (Claude Code, Codex CLI, Gemini CLI, Cursor)

Give your AI agents a deterministic math & grounding verifier in 3 lines of `mcp.json`:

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

### 4. CLI & Enterprise Benchmark

```bash
# Run the 8-case enterprise benchmark (SEC 10-Q, SaaS ARR, FinOps, Clinical)
numguard bench

# Verify files in CI/CD (exits non-zero on violation)
numguard check --source sec_10q.txt --output agent_summary.txt --format json
```

---

## Architecture

1. **Deterministic Extractor (`extract_numbers`)**: Parses accounting negatives `($14.5M)`, global currencies (`$`, `€`, `£`, `¥`, `₹`, ISO codes), Western & South Asian scales (`K/M/B/T`, `lakh/crore`), percentages, basis points (`250 bps → 2.5%`), and multiples (`12.5x`), while automatically ignoring calendar years (`2026`), version numbers (`v2`), and list bullets.
2. **Derived Arithmetic Graph**: Evaluates exact/tolerant `+, -, *, /, % change, margin, ratio` relationships across source figures so legitimate AI summaries (`$800M → $1.0B` = `25% YoY`) pass with zero false positives.
3. **Diagnostic Classifier**: Separates pure hallucinations from catastrophic unit/scale swaps, sign flips, and currency mismatches for immediate alerting and audit trails.

---

## Contributing & License

Contributions, edge-case benchmarks, and framework adapters (TypeScript/Go ports, OpenTelemetry exporters) are welcome.

Licensed under the [MIT License](LICENSE).
