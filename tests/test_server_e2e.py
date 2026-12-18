"""End-to-end JSON-RPC 2.0 stdio MCP server tests (in-process + subprocess)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from bom_dfm_preflight_mcp.metering import sign_credit_pack_token


def test_stdio_subprocess_e2e_all_four_tools(tmp_path: Path) -> None:
    priv = Ed25519PrivateKey.generate()
    priv_hex = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
    pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    # Sign a blind receipt for verify_blind_receipt
    receipt_payload = {
        "proposal_id": "prop-e2e-1",
        "ab_count": 3,
        "ba_count": 3,
        "net_gain": 0.125,
        "safety_violations": 0,
        "skipped_tests": 0,
        "admitted": True,
        "auto_activate_allowed": False,
        "fold_sha256": "b" * 64,
    }
    receipt_canonical = json.dumps(receipt_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    receipt = {
        **receipt_payload,
        "public_key_hex": pub_hex,
        "signature_hex": priv.sign(receipt_canonical).hex(),
    }

    # Sign an offline credit pack token
    credit_token = sign_credit_pack_token(
        private_key_hex=priv_hex,
        token_id="cpk_e2e_001",
        credits=50,
        tenant_id="e2e-tenant",
        pack_id="starter_50",
    )

    state_file = tmp_path / "e2e_metering.json"
    env = dict(os.environ)
    env["BOM_DFM_MCP_STATE_PATH"] = str(state_file)
    env["BOM_DFM_MCP_FREE_LIMIT"] = "2"
    env["BOM_DFM_MCP_CREDIT_PUBKEY_HEX"] = pub_hex

    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "pytest", "version": "1.0"}},
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
        # Call 1 (free tier 1/2): bom_dfm_preflight
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "bom_dfm_preflight",
                "arguments": {
                    "tenant_id": "e2e-tenant",
                    "bom_data": "Designator,Quantity,MPN,LCSC\nR1,1,RC0603FR-0710KL,C25804\n",
                    "dfm_spec": {"board_id": "e2e-board", "layer_count": 4},
                },
            },
        },
        # Call 2 (free tier 2/2): verify_blind_receipt
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "verify_blind_receipt",
                "arguments": {
                    "tenant_id": "e2e-tenant",
                    "receipt": receipt,
                    "trusted_pubkey_hex": pub_hex,
                },
            },
        },
        # Call 3 (exceeds free limit 2): should return QUOTA_EXCEEDED
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "bom_dfm_preflight",
                "arguments": {"tenant_id": "e2e-tenant"},
            },
        },
        # Call 4: activate_credit_pack_token (offline unlock)
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "activate_credit_pack_token",
                "arguments": {"tenant_id": "e2e-tenant", "token": credit_token},
            },
        },
        # Call 5: get_metering_status
        {
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "get_metering_status",
                "arguments": {"tenant_id": "e2e-tenant"},
            },
        },
        # Call 6: bom_dfm_preflight now succeeds using credit_pack
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "bom_dfm_preflight",
                "arguments": {
                    "tenant_id": "e2e-tenant",
                    "bom_data": [{"designator": "C1", "quantity": 1, "mpn": "CL10B104KB8NNNC", "lcsc": "C1591"}],
                },
            },
        },
    ]

    proc = subprocess.run(
        [sys.executable, "-m", "bom_dfm_preflight_mcp.server"],
        input="\n".join(json.dumps(r) for r in requests) + "\n",
        text=True,
        capture_output=True,
        env=env,
        check=True,
        timeout=15,
    )

    responses = [json.loads(line) for line in proc.stdout.strip().splitlines()]
    # notifications/initialized produces no response -> 9 responses
    assert len(responses) == 9
    by_id = {r["id"]: r["result"] for r in responses}

    assert by_id[1]["serverInfo"]["name"] == "bom-dfm-preflight-mcp"
    tool_names = {t["name"] for t in by_id[3]["tools"]}
    assert tool_names == {
        "bom_dfm_preflight",
        "verify_blind_receipt",
        "get_metering_status",
        "activate_credit_pack_token",
    }

    preflight_1 = json.loads(by_id[4]["content"][0]["text"])
    assert preflight_1["passed"] is True
    assert preflight_1["finish_decision"]["verdict_code"] == "FINISH_APPROVED"

    receipt_res = json.loads(by_id[5]["content"][0]["text"])
    assert receipt_res["verified"] is True

    assert by_id[6]["isError"] is True
    quota_err = json.loads(by_id[6]["content"][0]["text"])
    assert quota_err["error_code"] == "QUOTA_EXCEEDED"

    assert by_id[7]["isError"] is False
    act_res = json.loads(by_id[7]["content"][0]["text"])
    assert act_res["activated"] is True
    assert act_res["credits_added"] == 50

    status_res = json.loads(by_id[8]["content"][0]["text"])
    assert status_res["credit_balance"] == 50
    assert status_res["tier"] == "credit_pack"

    assert by_id[9]["isError"] is False
    preflight_2 = json.loads(by_id[9]["content"][0]["text"])
    assert preflight_2["metering"]["charged_from"] == "credit_pack"
    assert preflight_2["metering"]["status"]["credit_balance"] == 49
