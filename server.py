#!/usr/bin/env python3
"""MCP stdio server wrapping auditor.audit as one paid tool: audit_402.

Hardened: handle() never raises for any JSON value, input lines and
body_json are byte-capped, duplicate keys and NaN/Infinity constants
are rejected, and tool-input errors return isError true while a
payable:false audit is a normal result payload.
"""
import json
import sys

from auditor import MAX_INPUT_BYTES, audit, loads_strict

TOOLS = [{
    "name": "audit_402",
    "description": (
        "Audit a pasted x402 402 Payment Required JSON body (v1 or v2) "
        "for agent-buyer readiness: 0-100 score (50+ only when payable), "
        "payable yes/no on a structural-only basis, per-offer verdicts, "
        "coded issues (version, accepts, scheme, network, atomic amount, "
        "asset contract vs network, payTo EIP-55 checksum, resource URL, "
        "timeout, EIP-3009 extra name/version). Pure check over the "
        "supplied JSON; no network, no payment, no settlement guarantee."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "body": {
                "type": "object",
                "description": "The parsed 402 response body object.",
            },
            "body_json": {
                "type": "string",
                "description": "Alternative: the 402 body as a JSON string.",
            },
        },
    },
}]


def _tool_error(code, message):
    outcome = {"score": 0, "payable": False, "offers": 0,
               "offer_verdicts": [],
               "issues": [{"severity": "error", "code": code,
                           "message": message}]}
    return {"content": [{"type": "text", "text": json.dumps(outcome)}],
            "isError": True}


def _call_tool(params):
    if not isinstance(params, dict):
        return _tool_error("params_invalid", "params must be an object")
    if params.get("name") != "audit_402":
        return None  # caller turns this into a JSON-RPC error
    args = params.get("arguments")
    if args is None:
        args = {}
    if not isinstance(args, dict):
        return _tool_error("arguments_invalid",
                           "arguments must be an object")
    if "body" in args and "body_json" in args:
        return _tool_error("body_conflict",
                           "pass body or body_json, not both")
    body = args.get("body")
    if body is None and "body_json" in args:
        raw = args["body_json"]
        if not isinstance(raw, str):
            return _tool_error("body_json_invalid",
                               "body_json must be a string")
        if len(raw.encode("utf-8", "ignore")) > MAX_INPUT_BYTES:
            return _tool_error("input_too_large",
                               f"body_json exceeds {MAX_INPUT_BYTES} bytes")
        try:
            body = loads_strict(raw)
        except (ValueError, RecursionError) as exc:
            return _tool_error("invalid_json", str(exc)[:200])
    if body is None:
        return _tool_error("body_missing",
                           "pass body object or body_json string")
    outcome = audit(body)
    return {"content": [{"type": "text", "text": json.dumps(outcome)}],
            "isError": False}


def handle(req):
    """One JSON-RPC request -> response dict or None. Never raises."""
    try:
        if not isinstance(req, dict):
            return {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32600,
                              "message": "request must be an object"}}
        method = req.get("method", "")
        req_id = req.get("id")
        if "id" not in req:  # notification: never reply
            return None
        if req_id is None:
            return {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32600,
                              "message": "id must not be null"}}
        if method == "initialize":
            params = req.get("params")
            params = params if isinstance(params, dict) else {}
            result = {
                "protocolVersion": params.get("protocolVersion")
                if params.get("protocolVersion") in (
                    "2024-11-05", "2025-03-26", "2025-06-18")
                else "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "lotus-haross-x402-auditor",
                               "version": "0.2.2"},
            }
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            result = _call_tool(req.get("params"))
            if result is None:
                name = (req.get("params") or {}).get("name") \
                    if isinstance(req.get("params"), dict) else None
                return {"jsonrpc": "2.0", "id": req_id,
                        "error": {"code": -32602,
                                  "message": f"unknown tool {name!r}"[:200]}}
        elif method == "ping":
            result = {}
        else:
            return {"jsonrpc": "2.0", "id": req_id,
                    "error": {"code": -32601,
                              "message": f"unknown method {method!r}"[:200]}}
        return {"jsonrpc": "2.0", "id": req_id, "result": result}
    except Exception as exc:  # paid server must not die on one call
        return {"jsonrpc": "2.0",
                "id": req.get("id") if isinstance(req, dict) else None,
                "error": {"code": -32603,
                          "message": f"internal error: {type(exc).__name__}"}}


def main():
    while True:
        raw = sys.stdin.buffer.readline(MAX_INPUT_BYTES + 2)
        if not raw:
            break
        if len(raw) > MAX_INPUT_BYTES + 1:
            while raw and not raw.endswith(b"\n"):
                raw = sys.stdin.buffer.readline(MAX_INPUT_BYTES + 2)
            resp = {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32600,
                              "message": "input line too large"}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        line = raw.strip()
        if not line:
            continue
        try:
            req = loads_strict(line.decode("utf-8-sig"))
        except (ValueError, RecursionError, UnicodeDecodeError):
            resp = {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32700, "message": "parse error"}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        resp = handle(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
