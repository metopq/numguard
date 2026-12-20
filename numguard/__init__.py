"""NumGuard: Deterministic numeric, unit & arithmetic grounding verifier for AI agents and RAG."""

from numguard.core import (
    ClaimResult,
    ExtractedNumber,
    NumGuardError,
    Severity,
    VerificationReport,
    Violation,
    ViolationType,
    extract_numbers,
    guard,
    verify,
)
from numguard.adapters import (
    audit_jsonl,
    verify_messages,
    verify_rag_chunks,
)

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "ClaimResult",
    "ExtractedNumber",
    "NumGuardError",
    "Severity",
    "VerificationReport",
    "Violation",
    "ViolationType",
    "audit_jsonl",
    "extract_numbers",
    "guard",
    "verify",
    "verify_messages",
    "verify_rag_chunks",
]
