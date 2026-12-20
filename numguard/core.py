"""Core deterministic numeric, unit, currency, and arithmetic grounding engine (v0.2.0)."""

from __future__ import annotations

import functools
import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Iterable, Mapping, Sequence


class ViolationType(str, Enum):
    UNGROUNDED_NUMBER = "UNGROUNDED_NUMBER"
    UNIT_SCALE_SWAP = "UNIT_SCALE_SWAP"
    CURRENCY_MISMATCH = "CURRENCY_MISMATCH"
    SIGN_INVERSION = "SIGN_INVERSION"
    PERCENT_VALUE_CONFUSION = "PERCENT_VALUE_CONFUSION"
    UNIT_DIMENSION_MISMATCH = "UNIT_DIMENSION_MISMATCH"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"


_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
}


class NumGuardError(ValueError):
    """Raised when @guard(on_fail='raise') detects ungrounded numeric claims."""

    def __init__(self, report: VerificationReport) -> None:
        self.report = report
        summary = "; ".join(v.message for v in report.violations[:3])
        super().__init__(
            f"NumGuard blocked output ({len(report.violations)} violation(s)): {summary}"
        )


@dataclass(frozen=True)
class ExtractedNumber:
    raw: str
    value: float  # Normalized canonical value (e.g., USD base, mg, bytes, ms, percent)
    mantissa: float
    scale: float
    unit_kind: str  # "currency", "percent", "multiple", "mass", "volume", "data", "time", "plain"
    currency: str | None
    unit_label: str | None
    span: tuple[int, int]
    is_negative: bool
    context: str
    source_id: str | None = None


@dataclass
class Violation:
    violation_type: ViolationType
    severity: Severity
    claim: ExtractedNumber
    message: str
    closest_source: ExtractedNumber | None = None
    suggested_fix: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "violation_type": self.violation_type.value,
            "severity": self.severity.value,
            "raw_claim": self.claim.raw,
            "normalized_value": self.claim.value,
            "unit_kind": self.claim.unit_kind,
            "currency": self.claim.currency,
            "unit_label": self.claim.unit_label,
            "context": self.claim.context,
            "message": self.message,
            "closest_source": self.closest_source.raw if self.closest_source else None,
            "closest_source_id": self.closest_source.source_id if self.closest_source else None,
            "suggested_fix": self.suggested_fix,
        }


@dataclass
class ClaimResult:
    claim: ExtractedNumber
    grounded: bool
    match_type: str  # "exact", "tolerant", "derived", "ungrounded"
    matched_source: str | None = None
    matched_source_id: str | None = None
    derivation: str | None = None


@dataclass
class VerificationReport:
    passed: bool
    grounded_score: float
    total_claims: int
    grounded_claims: int
    latency_ms: float
    source_hash: str = ""
    output_hash: str = ""
    timestamp_utc: str = ""
    claims: list[ClaimResult] = field(default_factory=list)
    violations: list[Violation] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "grounded_score": round(self.grounded_score, 4),
            "total_claims": self.total_claims,
            "grounded_claims": self.grounded_claims,
            "latency_ms": round(self.latency_ms, 3),
            "source_sha256": self.source_hash,
            "output_sha256": self.output_hash,
            "timestamp_utc": self.timestamp_utc,
            "violations": [v.to_dict() for v in self.violations],
            "claims": [
                {
                    "raw": c.claim.raw,
                    "value": c.claim.value,
                    "unit_kind": c.claim.unit_kind,
                    "currency": c.claim.currency,
                    "unit_label": c.claim.unit_label,
                    "grounded": c.grounded,
                    "match_type": c.match_type,
                    "matched_source": c.matched_source,
                    "matched_source_id": c.matched_source_id,
                    "derivation": c.derivation,
                }
                for c in self.claims
            ],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_audit_json(self, indent: int = 2) -> str:
        """Compliance-grade audit envelope suitable for SOC 2 / EU AI Act Art. 14 logs."""
        envelope = {
            "schema": "numguard.audit/v1",
            "engine_version": "0.2.0",
            "verdict": "PASS" if self.passed else "FAIL",
            "timestamp_utc": self.timestamp_utc,
            "integrity": {
                "source_sha256": self.source_hash,
                "output_sha256": self.output_hash,
            },
            "metrics": {
                "grounded_score": round(self.grounded_score, 4),
                "total_claims": self.total_claims,
                "grounded_claims": self.grounded_claims,
                "violation_count": len(self.violations),
                "latency_ms": round(self.latency_ms, 3),
            },
            "violations": [v.to_dict() for v in self.violations],
        }
        return json.dumps(envelope, indent=indent)

    def to_sarif(self, artifact_uri: str = "agent_output.txt") -> str:
        """Export violations as SARIF 2.1.0 for GitHub Code Scanning / Security tab."""
        rules_seen: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        for v in self.violations:
            rid = f"numguard/{v.violation_type.value}"
            if rid not in rules_seen:
                rules_seen[rid] = {
                    "id": rid,
                    "name": v.violation_type.value,
                    "shortDescription": {"text": f"Numeric grounding violation: {v.violation_type.value}"},
                    "defaultConfiguration": {"level": _SARIF_LEVEL.get(v.severity, "warning")},
                }
            results.append(
                {
                    "ruleId": rid,
                    "level": _SARIF_LEVEL.get(v.severity, "warning"),
                    "message": {
                        "text": (
                            f"{v.message} Suggested fix: {v.suggested_fix}"
                            if v.suggested_fix
                            else v.message
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": artifact_uri},
                                "region": {
                                    "charOffset": v.claim.span[0],
                                    "charLength": max(1, v.claim.span[1] - v.claim.span[0]),
                                },
                            }
                        }
                    ],
                }
            )
        sarif = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "NumGuard",
                            "version": "0.2.0",
                            "informationUri": "https://github.com/metopq/numguard",
                            "rules": list(rules_seen.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }
        return json.dumps(sarif, indent=2)

    def to_markdown(self) -> str:
        status = "PASS" if self.passed else "FAIL"
        lines = [
            f"### NumGuard Report: {status}",
            f"- **Grounded Score:** {self.grounded_score * 100:.1f}% ({self.grounded_claims}/{self.total_claims})",
            f"- **Latency:** {self.latency_ms:.2f} ms",
        ]
        if self.violations:
            lines.append("\n#### Violations")
            lines.append("| Severity | Type | Claim | Detail | Suggested Fix |")
            lines.append("| :--- | :--- | :--- | :--- | :--- |")
            for v in self.violations:
                fix = f"`{v.suggested_fix}`" if v.suggested_fix else "—"
                lines.append(
                    f"| {v.severity.value} | `{v.violation_type.value}` | `{v.claim.raw}` | {v.message} | {fix} |"
                )
        return "\n".join(lines)


CURRENCY_SYMBOLS: dict[str, str] = {
    "$": "USD",
    "US$": "USD",
    "USD": "USD",
    "€": "EUR",
    "EUR": "EUR",
    "£": "GBP",
    "GBP": "GBP",
    "¥": "JPY",
    "JPY": "JPY",
    "₹": "INR",
    "INR": "INR",
    "RS.": "INR",
    "RS": "INR",
    "CHF": "CHF",
    "CAD": "CAD",
    "AUD": "AUD",
}

SCALE_MULTIPLIERS: dict[str, float] = {
    "k": 1e3,
    "thousand": 1e3,
    "m": 1e6,
    "mm": 1e6,
    "mn": 1e6,
    "million": 1e6,
    "b": 1e9,
    "bn": 1e9,
    "billion": 1e9,
    "t": 1e12,
    "tn": 1e12,
    "trillion": 1e12,
    "lakh": 1e5,
    "lakhs": 1e5,
    "crore": 1e7,
    "crores": 1e7,
    "cr": 1e7,
}

# Physical/unit normalization maps: token -> (unit_kind, multiplier_to_canonical)
PHYSICAL_UNITS: dict[str, tuple[str, float]] = {
    # Mass (canonical: mg)
    "mcg": ("mass", 0.001),
    "µg": ("mass", 0.001),
    "ug": ("mass", 0.001),
    "mg": ("mass", 1.0),
    "g": ("mass", 1000.0),
    "gram": ("mass", 1000.0),
    "grams": ("mass", 1000.0),
    "kg": ("mass", 1_000_000.0),
    # Volume (canonical: ml)
    "ml": ("volume", 1.0),
    "l": ("volume", 1000.0),
    "liter": ("volume", 1000.0),
    "liters": ("volume", 1000.0),
    "litre": ("volume", 1000.0),
    "litres": ("volume", 1000.0),
    # Data size (canonical: MB, decimal SI base 1000 for cloud FinOps clarity)
    "kb": ("data", 0.001),
    "mb": ("data", 1.0),
    "gb": ("data", 1000.0),
    "tb": ("data", 1_000_000.0),
    "pb": ("data", 1_000_000_000.0),
    # Time / latency (canonical: ms)
    "ms": ("time", 1.0),
    "msec": ("time", 1.0),
    "s": ("time", 1000.0),
    "sec": ("time", 1000.0),
    "secs": ("time", 1000.0),
    "second": ("time", 1000.0),
    "seconds": ("time", 1000.0),
    "min": ("time", 60_000.0),
    "mins": ("time", 60_000.0),
    "minute": ("time", 60_000.0),
    "minutes": ("time", 60_000.0),
    "hr": ("time", 3_600_000.0),
    "hrs": ("time", 3_600_000.0),
    "hour": ("time", 3_600_000.0),
    "hours": ("time", 3_600_000.0),
}

_NUMBER_PATTERN = re.compile(
    r"""
    (?P<open_paren>\()?
    (?P<sign>[+\-\u2212])?
    (?:(?P<pre_curr>US\$|USD|EUR|GBP|JPY|INR|CHF|CAD|AUD|Rs\.?|[$€£¥₹])\s*)?
    (?P<sign_after_curr>[+\-\u2212])?
    (?P<num>(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?)
    (?:\s*(?P<scale>trillion|billion|million|thousand|crores?|lakhs?|tn|bn|mn|mm|cr|k|m|b|t)(?![a-zA-Z]))?
    (?:\s*(?P<suffix>%|percent|pct|bps|basis\s+points?|x|mcg|µg|ug|mg|grams?|kg|ml|liters?|litres?|l|kb|mb|gb|tb|pb|msecs?|ms|seconds?|secs?|s|minutes?|mins?|min|hours?|hrs?|hr|g)(?![a-zA-Z]))?
    (?:\s+(?P<post_curr>USD|EUR|GBP|JPY|INR|CHF|CAD|AUD)\b)?
    (?P<close_paren>\))?
    """,
    re.VERBOSE | re.IGNORECASE,
)

_LIST_MARKER_RE = re.compile(r"(?:^|\n)\s*\d+[.)]\s+$")
_VERSION_PREFIX_RE = re.compile(
    r"(?:v|ver|version|q|fy|fy\s*|sec\s+|item\s+|article\s+|art\.?\s+|section\s+|step\s+|phase\s+|tier\s+|level\s+|gpt-|claude-|gemini-|llama-|python\s+|net-|net\s+|rule\s+|iso\s+|soc\s+)\s*$",
    re.IGNORECASE,
)
_DATE_CONTEXT_RE = re.compile(
    r"(?:\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.?\s+$|\b\d{4}-\d{2}-?$)",
    re.IGNORECASE,
)


def _is_non_metric_token(
    text: str,
    start: int,
    end: int,
    raw_num: str,
    unit_kind: str,
    scale: float,
    ignore_years: bool,
) -> bool:
    prefix = text[max(0, start - 20) : start]
    suffix = text[end : min(len(text), end + 10)]

    if start > 0 and text[start - 1].isalnum():
        return True
    if end < len(text) and text[end].isalnum():
        return True
    if unit_kind == "plain" and scale == 1.0:
        if (prefix.endswith("-") and len(prefix) >= 2 and prefix[-2].isdigit()) or (
            suffix.startswith("-") and len(suffix) >= 2 and suffix[1].isdigit()
        ):
            return True
        if _LIST_MARKER_RE.search(text[max(0, start - 10) : end + 2]):
            return True
        if _VERSION_PREFIX_RE.search(prefix):
            return True
        if _DATE_CONTEXT_RE.search(prefix) and raw_num.isdigit() and 1 <= int(raw_num) <= 31:
            return True
        if ignore_years and raw_num.isdigit() and len(raw_num) == 4:
            yr = int(raw_num)
            if 1900 <= yr <= 2100:
                return True
    return False


def extract_numbers(
    text: str, *, ignore_years: bool = True, source_id: str | None = None
) -> list[ExtractedNumber]:
    """Deterministically extract and normalize numbers, currencies, units, and multiples."""
    results: list[ExtractedNumber] = []
    for match in _NUMBER_PATTERN.finditer(text):
        raw_num = match.group("num")
        if not raw_num:
            continue

        start, end = match.span()
        open_p = bool(match.group("open_paren"))
        close_p = bool(match.group("close_paren"))
        accounting_neg = open_p and close_p

        if open_p and not close_p:
            start += 1
        if close_p and not open_p:
            end -= 1
        while start < end and text[start].isspace():
            start += 1
        while end > start and text[end - 1].isspace():
            end -= 1

        pre_curr = match.group("pre_curr")
        post_curr = match.group("post_curr")
        scale_str = match.group("scale")
        suffix_str = match.group("suffix")
        sign_str = match.group("sign") or match.group("sign_after_curr")

        currency: str | None = None
        if pre_curr:
            currency = CURRENCY_SYMBOLS.get(pre_curr.upper(), pre_curr.upper())
        elif post_curr:
            currency = CURRENCY_SYMBOLS.get(post_curr.upper(), post_curr.upper())

        scale = 1.0
        unit_kind = "plain"
        unit_label: str | None = None

        if scale_str:
            scale = SCALE_MULTIPLIERS.get(scale_str.lower(), 1.0)

        if suffix_str:
            s_low = suffix_str.lower().strip()
            if s_low in {"%", "percent", "pct"}:
                unit_kind = "percent"
                unit_label = "%"
            elif s_low.startswith("bps") or s_low.startswith("basis"):
                unit_kind = "percent"
                unit_label = "bps"
                scale = 0.01  # 100 bps = 1.0%
            elif s_low == "x":
                unit_kind = "multiple"
                unit_label = "x"
            elif s_low in PHYSICAL_UNITS:
                unit_kind, u_mult = PHYSICAL_UNITS[s_low]
                unit_label = s_low
                scale = scale * u_mult
        elif currency:
            unit_kind = "currency"
            unit_label = currency

        # Disambiguate "100m" (million) vs "100ms" (milliseconds) — regex handles ms before m.
        if _is_non_metric_token(
            text, start, end, raw_num, unit_kind, scale, ignore_years
        ):
            continue

        mantissa = float(raw_num.replace(",", ""))
        is_negative = accounting_neg or (sign_str in {"-", "\u2212"})
        signed_mantissa = -mantissa if is_negative else mantissa
        value = signed_mantissa * scale

        ctx_start = max(0, start - 35)
        ctx_end = min(len(text), end + 35)
        snippet = text[ctx_start:ctx_end].replace("\n", " ").strip()

        raw_str = text[start:end].strip()
        results.append(
            ExtractedNumber(
                raw=raw_str,
                value=value,
                mantissa=signed_mantissa,
                scale=scale,
                unit_kind=unit_kind,
                currency=currency,
                unit_label=unit_label,
                span=(start, end),
                is_negative=is_negative,
                context=snippet,
                source_id=source_id,
            )
        )
    return results


def _rel_close(a: float, b: float, rel_tol: float, abs_tol: float = 1e-6) -> bool:
    if a == b:
        return True
    if a == 0.0 or b == 0.0:
        return abs(a - b) <= abs_tol
    return abs(a - b) / max(abs(a), abs(b)) <= rel_tol


def _build_derived_index(
    source_nums: Sequence[ExtractedNumber], max_items: int = 80
) -> list[tuple[float, str, str]]:
    """Compute common deterministic derivations (sum, diff, avg, % change, ratio, margin, 3-item sum)."""
    unique: list[ExtractedNumber] = []
    seen: set[tuple[str, float]] = set()
    for n in source_nums:
        key = (n.unit_kind, round(n.value, 6))
        if key not in seen:
            seen.add(key)
            unique.append(n)
        if len(unique) >= max_items:
            break

    derived: list[tuple[float, str, str]] = []
    n_count = len(unique)

    # Pairwise derivations
    for i in range(n_count):
        a = unique[i]
        for j in range(i + 1, n_count):
            b = unique[j]
            if a.unit_kind == b.unit_kind and a.currency == b.currency:
                derived.append((a.value + b.value, a.unit_kind, f"{a.raw} + {b.raw}"))
                derived.append(((a.value + b.value) / 2.0, a.unit_kind, f"avg({a.raw}, {b.raw})"))
                derived.append((a.value - b.value, a.unit_kind, f"{a.raw} - {b.raw}"))
                derived.append((b.value - a.value, a.unit_kind, f"{b.raw} - {a.raw}"))
                if a.value != 0:
                    pct_ab = ((b.value - a.value) / abs(a.value)) * 100.0
                    derived.append((pct_ab, "percent", f"({b.raw} - {a.raw}) / {a.raw}"))
                    derived.append(((b.value / a.value) * 100.0, "percent", f"{b.raw} / {a.raw} %"))
                    derived.append((b.value / a.value, "multiple", f"{b.raw} / {a.raw}"))
                if b.value != 0:
                    pct_ba = ((a.value - b.value) / abs(b.value)) * 100.0
                    derived.append((pct_ba, "percent", f"({a.raw} - {b.raw}) / {b.raw}"))
                    derived.append(((a.value / b.value) * 100.0, "percent", f"{a.raw} / {b.raw} %"))
                    derived.append((a.value / b.value, "multiple", f"{a.raw} / {b.raw}"))
            if a.unit_kind == "currency" and b.unit_kind == "percent":
                derived.append((a.value * (b.value / 100.0), "currency", f"{a.raw} * {b.raw}"))
            elif b.unit_kind == "currency" and a.unit_kind == "percent":
                derived.append((b.value * (a.value / 100.0), "currency", f"{b.raw} * {a.raw}"))
            elif a.unit_kind == "currency" and b.unit_kind == "plain":
                derived.append((a.value * b.value, "currency", f"{a.raw} * {b.raw}"))
                if b.value != 0:
                    derived.append((a.value / b.value, "currency", f"{a.raw} / {b.raw}"))
            elif b.unit_kind == "currency" and a.unit_kind == "plain":
                derived.append((b.value * a.value, "currency", f"{b.raw} * {a.raw}"))
                if a.value != 0:
                    derived.append((b.value / a.value, "currency", f"{b.raw} / {a.raw}"))
            elif a.unit_kind in {"data", "time", "mass", "volume"} and b.unit_kind == "plain":
                derived.append((a.value * b.value, a.unit_kind, f"{a.raw} * {b.raw}"))
                if b.value != 0:
                    derived.append((a.value / b.value, a.unit_kind, f"{a.raw} / {b.raw}"))
            elif b.unit_kind in {"data", "time", "mass", "volume"} and a.unit_kind == "plain":
                derived.append((b.value * a.value, b.unit_kind, f"{b.raw} * {a.raw}"))
                if a.value != 0:
                    derived.append((b.value / a.value, b.unit_kind, f"{b.raw} / {a.raw}"))

    # 3-item sums & averages (common in table totals / quarterly rollups), capped for <2ms speed
    cap3 = min(n_count, 16)
    for i in range(cap3):
        a = unique[i]
        for j in range(i + 1, cap3):
            b = unique[j]
            if a.unit_kind != b.unit_kind or a.currency != b.currency:
                continue
            for k in range(j + 1, cap3):
                c = unique[k]
                if c.unit_kind == a.unit_kind and c.currency == a.currency:
                    total = a.value + b.value + c.value
                    derived.append((total, a.unit_kind, f"{a.raw} + {b.raw} + {c.raw}"))
                    derived.append((total / 3.0, a.unit_kind, f"avg({a.raw}, {b.raw}, {c.raw})"))

    return derived


def _classify_violation(
    claim: ExtractedNumber, sources: Sequence[ExtractedNumber], rel_tol: float
) -> Violation:
    # 1. Sign inversion (same magnitude & unit, opposite sign)
    for s in sources:
        if (
            s.unit_kind == claim.unit_kind
            and s.currency == claim.currency
            and _rel_close(abs(claim.value), abs(s.value), rel_tol)
            and claim.is_negative != s.is_negative
            and claim.value != 0
        ):
            return Violation(
                violation_type=ViolationType.SIGN_INVERSION,
                severity=Severity.CRITICAL,
                claim=claim,
                closest_source=s,
                suggested_fix=s.raw,
                message=f"Sign inverted: output states '{claim.raw}' but source has '{s.raw}'.",
            )

    # 2. Unit / scale swap (same mantissa, different power of 10 e.g. $4.2M vs $4.2B, 25 mg vs 25 g, 500ms vs 500s)
    for s in sources:
        if (
            s.unit_kind == claim.unit_kind
            and _rel_close(abs(claim.mantissa), abs(s.mantissa), rel_tol)
            and s.scale != claim.scale
        ):
            return Violation(
                violation_type=ViolationType.UNIT_SCALE_SWAP,
                severity=Severity.CRITICAL,
                claim=claim,
                closest_source=s,
                suggested_fix=s.raw,
                message=(
                    f"Scale mismatch: output states '{claim.raw}' ({claim.value:,.3f}) "
                    f"but source has '{s.raw}' ({s.value:,.3f})."
                ),
            )

    # 3. Currency mismatch (same numeric value, different currency)
    if claim.unit_kind == "currency":
        for s in sources:
            if (
                s.unit_kind == "currency"
                and s.currency != claim.currency
                and _rel_close(claim.value, s.value, rel_tol)
            ):
                return Violation(
                    violation_type=ViolationType.CURRENCY_MISMATCH,
                    severity=Severity.HIGH,
                    claim=claim,
                    closest_source=s,
                    suggested_fix=s.raw,
                    message=(
                        f"Currency mismatch: output states '{claim.raw}' ({claim.currency}) "
                        f"but source has '{s.raw}' ({s.currency})."
                    ),
                )

    # 4. Percent vs value confusion
    for s in sources:
        if (
            s.unit_kind != claim.unit_kind
            and (s.unit_kind == "percent" or claim.unit_kind == "percent")
            and _rel_close(abs(claim.mantissa), abs(s.mantissa), rel_tol)
        ):
            return Violation(
                violation_type=ViolationType.PERCENT_VALUE_CONFUSION,
                severity=Severity.HIGH,
                claim=claim,
                closest_source=s,
                suggested_fix=s.raw,
                message=(
                    f"Unit confusion: output states '{claim.raw}' ({claim.unit_kind}) "
                    f"but source has '{s.raw}' ({s.unit_kind})."
                ),
            )

    # 5. Dimension mismatch across physical units (e.g., 25 mg vs 25 ml)
    for s in sources:
        if (
            s.unit_kind != claim.unit_kind
            and s.unit_kind in {"mass", "volume", "data", "time"}
            and claim.unit_kind in {"mass", "volume", "data", "time"}
            and _rel_close(abs(claim.mantissa), abs(s.mantissa), rel_tol)
        ):
            return Violation(
                violation_type=ViolationType.UNIT_DIMENSION_MISMATCH,
                severity=Severity.CRITICAL,
                claim=claim,
                closest_source=s,
                suggested_fix=s.raw,
                message=(
                    f"Unit dimension mismatch: output states '{claim.raw}' ({claim.unit_kind}) "
                    f"but source has '{s.raw}' ({s.unit_kind})."
                ),
            )

    # 6. Pure ungrounded / hallucinated number
    return Violation(
        violation_type=ViolationType.UNGROUNDED_NUMBER,
        severity=Severity.HIGH,
        claim=claim,
        closest_source=None,
        suggested_fix=None,
        message=f"Ungrounded number '{claim.raw}' not found in or derivable from source context.",
    )


def _normalize_sources(
    sources: str | Mapping[str, str] | Iterable[str],
) -> tuple[list[tuple[str, str]], str]:
    if isinstance(sources, str):
        return [("source_0", sources)], sources
    if isinstance(sources, Mapping):
        pairs = [(str(k), str(v)) for k, v in sources.items()]
        return pairs, "\n".join(v for _, v in pairs)
    items = [str(s) for s in sources]
    pairs = [(f"chunk_{i}", txt) for i, txt in enumerate(items)]
    return pairs, "\n".join(items)


def _sha256_short(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def verify(
    output: str,
    sources: str | Mapping[str, str] | Iterable[str],
    *,
    tolerance: float = 0.01,
    allow_derived: bool = True,
    ignore_years: bool = True,
    strict_currency: bool = True,
) -> VerificationReport:
    """Verify every numeric, currency, unit, and derived arithmetic claim in an LLM output."""
    t0 = time.perf_counter()

    source_pairs, joined_sources = _normalize_sources(sources)
    source_nums: list[ExtractedNumber] = []
    for sid, stext in source_pairs:
        source_nums.extend(extract_numbers(stext, ignore_years=ignore_years, source_id=sid))

    claim_nums = extract_numbers(output, ignore_years=ignore_years)
    derived_index = _build_derived_index(source_nums) if allow_derived else []

    claim_results: list[ClaimResult] = []
    violations: list[Violation] = []
    grounded_count = 0

    for claim in claim_nums:
        matched_source: ExtractedNumber | None = None
        match_type = "ungrounded"
        derivation_expr: str | None = None

        for s in source_nums:
            compatible_kind = (
                s.unit_kind == claim.unit_kind
                or (claim.unit_kind == "plain" and s.unit_kind == "currency" and not strict_currency)
            )
            compatible_curr = (
                not strict_currency
                or claim.currency is None
                or s.currency is None
                or claim.currency == s.currency
            )
            if compatible_kind and compatible_curr:
                if claim.value == s.value:
                    matched_source = s
                    match_type = "exact"
                    break
                # High-reliability SLA "nines" (e.g., 99.9% vs 99.99%) are 10x downtime errors; tighten tolerance.
                eff_tol = (
                    min(tolerance, 0.00005)
                    if claim.unit_kind == "percent" and abs(claim.value) >= 99.0 and abs(s.value) >= 99.0
                    else tolerance
                )
                if _rel_close(claim.value, s.value, eff_tol):
                    matched_source = s
                    match_type = "tolerant"
                    break

        if matched_source is None and allow_derived:
            for d_val, d_kind, d_expr in derived_index:
                if d_kind == claim.unit_kind and _rel_close(claim.value, d_val, max(tolerance, 0.015)):
                    match_type = "derived"
                    derivation_expr = d_expr
                    break

        if match_type != "ungrounded":
            grounded_count += 1
            claim_results.append(
                ClaimResult(
                    claim=claim,
                    grounded=True,
                    match_type=match_type,
                    matched_source=matched_source.raw if matched_source else None,
                    matched_source_id=matched_source.source_id if matched_source else None,
                    derivation=derivation_expr,
                )
            )
        else:
            violation = _classify_violation(claim, source_nums, tolerance)
            violations.append(violation)
            claim_results.append(
                ClaimResult(
                    claim=claim,
                    grounded=False,
                    match_type="ungrounded",
                )
            )

    total = len(claim_nums)
    score = 1.0 if total == 0 else grounded_count / total
    latency_ms = (time.perf_counter() - t0) * 1000.0

    return VerificationReport(
        passed=len(violations) == 0,
        grounded_score=score,
        total_claims=total,
        grounded_claims=grounded_count,
        latency_ms=latency_ms,
        source_hash=_sha256_short(joined_sources),
        output_hash=_sha256_short(output),
        timestamp_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        claims=claim_results,
        violations=violations,
    )


def guard(
    *,
    sources_arg: str = "sources",
    tolerance: float = 0.01,
    allow_derived: bool = True,
    on_fail: str = "raise",
) -> Callable[[Callable[..., str]], Callable[..., Any]]:
    """Decorator to deterministically guard any LLM or agent function against numeric hallucinations."""
    if on_fail not in {"raise", "flag", "redact"}:
        raise ValueError("on_fail must be one of: 'raise', 'flag', 'redact'")

    def decorator(func: Callable[..., str]) -> Callable[..., Any]:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            sources = kwargs.get(sources_arg, "")
            output = func(*args, **kwargs)
            report = verify(
                output,
                sources,
                tolerance=tolerance,
                allow_derived=allow_derived,
            )
            if report.passed:
                return (output, report) if on_fail == "flag" else output
            if on_fail == "raise":
                raise NumGuardError(report)
            if on_fail == "flag":
                return output, report
            redacted = output
            spans = sorted(
                (v.claim.span for v in report.violations),
                key=lambda sp: sp[0],
                reverse=True,
            )
            for s_idx, e_idx in spans:
                redacted = (
                    redacted[:s_idx]
                    + f"[UNVERIFIED: {redacted[s_idx:e_idx]}]"
                    + redacted[e_idx:]
                )
            return redacted

        return wrapper

    return decorator
