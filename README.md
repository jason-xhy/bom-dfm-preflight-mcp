# bom-dfm-preflight-mcp

Zero-bloat, deterministic **BOM (CSV/JSON) + JLCPCB/EasyEDA 2/4/6-layer DFM preflight** MCP server with **Ed25519 blind receipt verification** and **offline Ed25519-signed credit-pack metering**.

- **Runtime dependencies**: `cryptography>=42.0` only (standard library `csv`, `json`, `hashlib`, `sys`).
- **Transport**: Standard JSON-RPC 2.0 `stdio` (`bom-dfm-preflight-mcp` or `python -m bom_dfm_preflight_mcp.server`).
- **Zero backend required**: All preflight checks, Ed25519 receipt verifications, and `BDP1` credit-pack token activations run 100% locally.

## Quick Setup

### `uvx` (CLI / Smoke Test)

```bash
uvx bom-dfm-preflight-mcp
```

Or run directly from GitHub via `uvx`:

```bash
uvx --from git+https://github.com/jason-xhy/bom-dfm-preflight-mcp bom-dfm-preflight-mcp
```

Repository: https://github.com/jason-xhy/bom-dfm-preflight-mcp

### Cursor (`~/.cursor/mcp.json` or `.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "bom-dfm-preflight": {
      "command": "uvx",
      "args": ["bom-dfm-preflight-mcp"]
    }
  }
}
```

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "bom-dfm-preflight": {
      "command": "uvx",
      "args": ["bom-dfm-preflight-mcp"],
      "env": {
        "BOM_DFM_MCP_FREE_LIMIT": "25"
      }
    }
  }
}
```

## Tools

| Tool | Purpose |
| --- | --- |
| `bom_dfm_preflight` | Runs `BOM-001`..`BOM-007` (CSV/JSON BOM checks), JLCPCB 2/4/6-layer `DFM-000`..`DFM-006` geometry & DRC/unrouted-net checks, and returns a deterministic `FinishGateDecision`. |
| `verify_blind_receipt` | Verifies an out-of-band Ed25519 admission receipt (enforcing `auto_activate_allowed == false`, `admitted == true`, zero safety/skipped violations) plus optional SHA-256 artifact digest verification. |
| `get_metering_status` | Returns current free-tier quota, credit-pack balance, redeemed token count, and self-serve upgrade pointer for a `tenant_id`. |
| `activate_credit_pack_token` | Verifies an offline Ed25519-signed `BDP1.<payload>.<signature>` credit-pack token (with replay protection) and credits the tenant balance locally. |

## Sample JSON Output (`bom_dfm_preflight`)

```json
{
  "board_convergence": {
    "converged": true,
    "drc_errors": 0,
    "unrouted_nets": 0,
    "verdict_code": "FINISH_APPROVED"
  },
  "board_id": "sensor-node-rev2",
  "bom_items_checked": 2,
  "error_count": 0,
  "evidence_digests": {
    "bom_dfm_preflight_snapshot": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "easyeda_drc_snapshot": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"
  },
  "findings": [],
  "finish_decision": {
    "missing_obligations": [],
    "missing_slots": [],
    "passed": true,
    "verdict_code": "FINISH_APPROVED"
  },
  "layer_count": 4,
  "metering": {
    "allowed": true,
    "charged_from": "free_tier",
    "error_code": null,
    "status": {
      "credit_balance": 0,
      "free_limit": 25,
      "free_remaining": 24,
      "free_used": 1,
      "redeemed_tokens": 0,
      "tenant_id": "default",
      "tier": "free"
    },
    "units_charged": 1
  },
  "passed": true,
  "warning_count": 0
}
```

## Development & Verification

```bash
uv run --with pytest pytest -q
```

## License

MIT — see [LICENSE](LICENSE).
