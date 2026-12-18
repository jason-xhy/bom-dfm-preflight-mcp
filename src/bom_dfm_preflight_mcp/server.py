"""Standard JSON-RPC 2.0 stdio MCP server for BOM/DFM preflight, receipt verification, and metering."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Mapping, TextIO

from bom_dfm_preflight_mcp.metering import MeteringConfig, MeteringEngine
from bom_dfm_preflight_mcp.preflight import run_bom_dfm_preflight
from bom_dfm_preflight_mcp.receipt import verify_blind_receipt

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "bom-dfm-preflight-mcp"
SERVER_VERSION = "0.1.0"

_TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "bom_dfm_preflight",
        "description": (
            "Run deterministic BOM (CSV/JSON) and JLCPCB/EasyEDA 2/4/6-layer DFM preflight "
            "checks with FinishGateDecision enforcement."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tenant_id": {"type": "string", "default": "default"},
                "bom_data": {
                    "description": "BOM payload as CSV string, JSON string, or list/object of component rows.",
                    "type": ["string", "array", "object"],
                },
                "bom_format": {"type": "string", "enum": ["auto", "csv", "json"], "default": "auto"},
                "dfm_spec": {
                    "type": "object",
                    "properties": {
                        "board_id": {"type": "string"},
                        "layer_count": {"type": "integer", "enum": [2, 4, 6]},
                        "min_trace_width_mm": {"type": "number"},
                        "min_clearance_mm": {"type": "number"},
                        "min_via_drill_mm": {"type": "number"},
                        "min_annular_ring_mm": {"type": "number"},
                        "drc_errors": {"type": "integer"},
                        "unrouted_nets": {"type": "integer"},
                    },
                },
            },
        },
    },
    {
        "name": "verify_blind_receipt",
        "description": (
            "Verify an out-of-band Ed25519 admission receipt (enforcing auto_activate_allowed=False) "
            "and optional SHA-256 artifact digest."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["receipt", "trusted_pubkey_hex"],
            "properties": {
                "tenant_id": {"type": "string", "default": "default"},
                "receipt": {"type": "object"},
                "trusted_pubkey_hex": {"type": "string"},
                "expected_artifact_sha256": {"type": "string"},
                "artifact_utf8": {"type": "string"},
                "artifact_path": {"type": "string"},
            },
        },
    },
    {
        "name": "get_metering_status",
        "description": "Inspect local-first Freemium free-tier quota, credit pack balance, and self-serve upgrade pointer.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tenant_id": {"type": "string", "default": "default"},
            },
        },
    },
    {
        "name": "activate_credit_pack_token",
        "description": (
            "Verify and redeem an offline Ed25519-signed BDP1 credit-pack token to unlock additional "
            "preflight and receipt-verification credits without a backend server."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["token"],
            "properties": {
                "tenant_id": {"type": "string", "default": "default"},
                "token": {"type": "string", "description": "Signed BDP1.<payload>.<signature> credit-pack token."},
                "trusted_pubkey_hex": {
                    "type": "string",
                    "description": "Optional Ed25519 public key hex overriding BOM_DFM_MCP_CREDIT_PUBKEY_HEX.",
                },
            },
        },
    },
]


class BomDfmPreflightMCPServer:
    """Pure-Python JSON-RPC 2.0 stdio MCP server with offline credit-pack metering."""

    def __init__(self, metering: MeteringEngine | None = None) -> None:
        self.metering = metering or MeteringEngine()

    def _tool_result(self, payload: Mapping[str, Any], *, is_error: bool = False) -> dict[str, Any]:
        return {
            "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
            "isError": is_error,
        }

    def _handle_tool_call(self, params: Mapping[str, Any]) -> dict[str, Any]:
        name = str(params.get("name", ""))
        args = params.get("arguments") or {}
        if not isinstance(args, Mapping):
            return self._tool_result(
                {"error_code": "INVALID_ARGUMENTS", "message": "arguments must be an object"},
                is_error=True,
            )

        tenant_id = str(args.get("tenant_id", "default"))

        if name == "get_metering_status":
            return self._tool_result(self.metering.get_status(tenant_id).to_dict())

        if name == "activate_credit_pack_token":
            token = args.get("token")
            if not isinstance(token, str) or not token.strip():
                return self._tool_result(
                    {"error_code": "INVALID_ARGUMENTS", "message": "token (non-empty string) is required"},
                    is_error=True,
                )
            pubkey = args.get("trusted_pubkey_hex")
            if pubkey is not None and not isinstance(pubkey, str):
                return self._tool_result(
                    {"error_code": "INVALID_ARGUMENTS", "message": "trusted_pubkey_hex must be a string"},
                    is_error=True,
                )
            activation = self.metering.activate_credit_pack_token(
                token=token,
                tenant_id=tenant_id,
                trusted_pubkey_hex=pubkey,
            )
            return self._tool_result(activation.to_dict(), is_error=not activation.activated)

        if name not in ("bom_dfm_preflight", "verify_blind_receipt"):
            return self._tool_result(
                {"error_code": "UNKNOWN_TOOL", "message": f"Unknown tool: {name}"},
                is_error=True,
            )

        decision = self.metering.consume(tenant_id, units=1)
        if not decision.allowed:
            return self._tool_result(
                {
                    "error_code": decision.error_code,
                    "metering": decision.to_dict(),
                },
                is_error=True,
            )

        if name == "bom_dfm_preflight":
            result = run_bom_dfm_preflight(
                bom_data=args.get("bom_data"),
                bom_format=str(args.get("bom_format", "auto")),
                dfm_spec=args.get("dfm_spec"),
            )
            payload = result.to_dict()
            payload["metering"] = decision.to_dict()
            return self._tool_result(payload, is_error=False)

        receipt = args.get("receipt")
        pubkey = args.get("trusted_pubkey_hex")
        if not isinstance(receipt, Mapping) or not isinstance(pubkey, str):
            return self._tool_result(
                {
                    "error_code": "INVALID_ARGUMENTS",
                    "message": "receipt (object) and trusted_pubkey_hex (string) are required",
                },
                is_error=True,
            )
        verdict = verify_blind_receipt(
            receipt,
            trusted_pubkey_hex=pubkey,
            expected_artifact_sha256=args.get("expected_artifact_sha256"),
            artifact_utf8=args.get("artifact_utf8"),
            artifact_path=args.get("artifact_path"),
        )
        payload = verdict.to_dict()
        payload["metering"] = decision.to_dict()
        return self._tool_result(payload, is_error=False)

    def handle_request(self, request: Mapping[str, Any]) -> dict[str, Any] | None:
        """Process a single JSON-RPC 2.0 request object. Returns None for notifications."""
        if request.get("jsonrpc") != "2.0" or "method" not in request:
            return {
                "jsonrpc": "2.0",
                "id": request.get("id"),
                "error": {"code": -32600, "message": "Invalid Request"},
            }

        req_id = request.get("id")
        method = str(request["method"])
        params = request.get("params") or {}

        if method == "notifications/initialized" and req_id is None:
            return None

        if method == "initialize":
            result: dict[str, Any] = {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": _TOOLS_SPEC}
        elif method == "tools/call":
            if not isinstance(params, Mapping):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid params"},
                }
            result = self._handle_tool_call(params)
        else:
            if req_id is None:
                return None
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }

        if req_id is None:
            return None
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def serve_stdio(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> None:
        """Run the newline-delimited JSON-RPC 2.0 stdio loop."""
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError as exc:
                resp: dict[str, Any] | None = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
            else:
                if not isinstance(req, Mapping):
                    resp = {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32600, "message": "Invalid Request"},
                    }
                else:
                    resp = self.handle_request(req)
            if resp is not None:
                out_stream.write(json.dumps(resp) + "\n")
                out_stream.flush()


def main() -> None:
    state_env = os.environ.get("BOM_DFM_MCP_STATE_PATH")
    free_limit_env = os.environ.get("BOM_DFM_MCP_FREE_LIMIT")
    credit_pubkey_env = os.environ.get("BOM_DFM_MCP_CREDIT_PUBKEY_HEX")
    default_state = Path.home() / ".bom-dfm-preflight-mcp" / "metering.json"
    config = MeteringConfig(
        free_tier_limit=int(free_limit_env) if free_limit_env is not None else 25,
        state_path=Path(state_env) if state_env else default_state,
        credit_pubkey_hex=credit_pubkey_env or None,
    )
    server = BomDfmPreflightMCPServer(metering=MeteringEngine(config))
    server.serve_stdio()


if __name__ == "__main__":
    main()
