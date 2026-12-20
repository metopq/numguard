"""Comprehensive zero-dependency test suite for NumGuard v0.2.0 (unittest & pytest compatible)."""

import json
import tempfile
import unittest
from pathlib import Path

from numguard import (
    NumGuardError,
    ViolationType,
    audit_jsonl,
    guard,
    verify,
    verify_messages,
    verify_rag_chunks,
)
from numguard.mcp_server import handle_request


class TestNumGuardV2(unittest.TestCase):
    def test_exact_currency_and_scale_equivalence(self):
        source = "Q3 2026 revenue was $4.2 billion and net cash was $850 million."
        output = "Revenue reached $4,200 million with $0.85B in net cash."
        report = verify(output, source)
        self.assertTrue(report.passed)
        self.assertEqual(report.grounded_score, 1.0)
        self.assertLess(report.latency_ms, 50.0)

    def test_catches_unit_scale_swap_and_suggests_fix(self):
        source = "Annual revenue was $4.2 billion."
        output = "Annual revenue was $4.2 million."
        report = verify(output, source)
        self.assertFalse(report.passed)
        self.assertEqual(report.violations[0].violation_type, ViolationType.UNIT_SCALE_SWAP)
        self.assertEqual(report.violations[0].suggested_fix, "$4.2 billion")

    def test_catches_sign_inversion_accounting_parentheses(self):
        source = "GAAP operating income was ($14.5M) on $120M revenue."
        output = "GAAP operating profit was $14.5M on $120M revenue."
        report = verify(output, source)
        self.assertFalse(report.passed)
        self.assertTrue(
            any(v.violation_type == ViolationType.SIGN_INVERSION for v in report.violations)
        )

    def test_catches_currency_mismatch(self):
        source = "The European licensing deal is valued at €18.5M."
        output = "The European licensing deal is valued at $18.5M."
        report = verify(output, source)
        self.assertFalse(report.passed)
        self.assertEqual(report.violations[0].violation_type, ViolationType.CURRENCY_MISMATCH)

    def test_catches_percent_value_confusion(self):
        source = "Operating margin stood at 14.2%."
        output = "Operating profit stood at $14.2 million."
        report = verify(output, source)
        self.assertFalse(report.passed)
        self.assertEqual(
            report.violations[0].violation_type, ViolationType.PERCENT_VALUE_CONFUSION
        )

    def test_physical_units_mass_volume_data_time(self):
        self.assertTrue(verify("Do not exceed 2 g per day.", "Max dose is 2,000 mg.").passed)
        self.assertFalse(verify("Give 500 g daily.", "Give 500 mg daily.").passed)
        self.assertEqual(
            verify("Administer 100 ml.", "Contains 100 mg.").violations[0].violation_type,
            ViolationType.UNIT_DIMENSION_MISMATCH,
        )
        self.assertTrue(verify("Index holds 2,500 GB.", "Index holds 2.5 TB.").passed)
        self.assertFalse(verify("Latency is 12 s.", "Latency is 12 ms.").passed)

    def test_three_item_sum_and_two_item_avg(self):
        self.assertTrue(verify("Total was $350M.", "Q1: $100M, Q2: $120M, Q3: $130M.").passed)
        self.assertTrue(verify("Average load was 150.", "Node A had 120 and Node B had 180.").passed)

    def test_sarif_and_audit_envelope_exports(self):
        report = verify("Revenue was $4.2M.", "Revenue was $4.2B.")
        sarif = json.loads(report.to_sarif())
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "numguard/UNIT_SCALE_SWAP")

        audit = json.loads(report.to_audit_json())
        self.assertEqual(audit["schema"], "numguard.audit/v1")
        self.assertEqual(audit["verdict"], "FAIL")
        self.assertEqual(len(audit["integrity"]["source_sha256"]), 16)

    def test_rag_chunks_provenance_and_messages_adapter(self):
        chunks = [
            {"id": "sec_10q_p4", "text": "Q3 revenue was $4.2 billion."},
            {"id": "sec_10q_p9", "text": "Cash balance was $850 million."},
        ]
        report = verify_rag_chunks("Revenue was $4.2 billion.", chunks)
        self.assertTrue(report.passed)
        self.assertEqual(report.claims[0].matched_source_id, "sec_10q_p4")

        msgs = [
            {"role": "tool", "content": "ARR is $45M with 118% NRR."},
            {"role": "assistant", "content": "ARR is $45M and NRR is 118%."},
        ]
        self.assertTrue(verify_messages(msgs).passed)

    def test_batch_audit_jsonl(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as tf:
            tf.write(json.dumps({"id": "1", "source": "Rev $10M", "output": "Rev $10M"}) + "\n")
            tf.write(json.dumps({"id": "2", "source": "Rev $10B", "output": "Rev $10M"}) + "\n")
            path = Path(tf.name)
        try:
            res = audit_jsonl(path)
            self.assertEqual(res["total_records"], 2)
            self.assertEqual(res["passed"], 1)
            self.assertEqual(res["failed"], 1)
        finally:
            path.unlink(missing_ok=True)

    def test_guard_decorator_modes(self):
        @guard(sources_arg="context", on_fail="raise")
        def fn_raise(*, context: str) -> str:
            return "Revenue was $999M."

        with self.assertRaises(NumGuardError):
            fn_raise(context="Revenue was $100M.")

        @guard(sources_arg="context", on_fail="redact")
        def fn_redact(*, context: str) -> str:
            return "Revenue was $100M and backlog was $999M."

        out = fn_redact(context="Revenue was $100M.")
        self.assertIn("$100M", out)
        self.assertIn("[UNVERIFIED: $999M]", out)

    def test_mcp_server_protocol(self):
        init_resp = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "numguard")
        call_resp = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "verify_numbers",
                    "arguments": {
                        "sources": "Q3 revenue was $4.2B.",
                        "output": "Q3 revenue was $4.2M.",
                    },
                },
            }
        )
        self.assertTrue(call_resp["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
