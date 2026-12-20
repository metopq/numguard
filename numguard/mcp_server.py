"""Zero-dependency stdio Model Context Protocol (MCP) server for NumGuard.

Attach to Claude Code, Codex CLI, Gemini CLI, Cursor, or any MCP-compatible agent host:

    {
      "mcpServers": {
        "numguard": {
          "command": "python3",
          "args": ["-m", "numguard.mcp_server"]
        }
      }
    }
"""

from __future__ import annotations

import json
import sys
from typing import Any

from numguard import __version__
from numguard.core import verify

TOOL_SCHEMA = {
    "name": "verify_numbers",
    "description": (
        "Deterministically verify every number, currency, percentage, basis-point value, "
        "and derived arithmetic claim in an AI-generated output against source context in <2ms. "
        "Detects ungrounded numbers, unit/scale swaps ($M vs $B), currency mismatches, and sign inversions."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "output": {
                "type": "string",
                "description": "The AI-generated answer or report text to verify.",
            },
            "sources": {
                "type": "string",
                "description": "The ground-truth source documents, filings, or tool outputs.",
            },
            "tolerance": {
                "type": "number",
                "description": "Relative rounding tolerance (default 0.01 = 1%).",
                "default": 0.01,
            },
            "allow_derived": {
                "type": "boolean",
                "description": "Allow mathematically derived sums, diffs, ratios, and % changes.",
                "default": True,
            },
        },
        "required": ["output", "sources"],
    },
}


def handle_request(req: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP message."""
    method = req.get("method")
    req_id = req.get("id")

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "numguard", "version": __version__},
            },
        }

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": [TOOL_SCHEMA]},
        }

    if method == "tools/call":
        params = req.get("params", {})
        if params.get("name") != "verify_numbers":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {params.get('name')}"},
            }
        args = params.get("arguments", {})
        report = verify(
            output=str(args.get("output", "")),
            sources=str(args.get("sources", "")),
            tolerance=float(args.get("tolerance", 0.01)),
            allow_derived=bool(args.get("allow_derived", True)),
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": report.to_json()}],
                "isError": not report.passed,
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue

        resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
