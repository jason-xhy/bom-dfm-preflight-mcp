"""Clean-room deterministic BOM (CSV/JSON) & JLCPCB/EasyEDA DFM preflight MCP server."""

from bom_dfm_preflight_mcp.metering import (
    CreditPackActivationResult,
    MeteringConfig,
    MeteringDecision,
    MeteringEngine,
    MeteringStatus,
    sign_credit_pack_token,
)
from bom_dfm_preflight_mcp.preflight import (
    JLCPCB_RULES_BY_LAYER,
    BoardConvergenceVerdict,
    DFMSpec,
    FinishGateDecision,
    JLCPCBLayerRules,
    PreflightFinding,
    PreflightResult,
    run_bom_dfm_preflight,
)
from bom_dfm_preflight_mcp.receipt import (
    ReceiptVerificationResult,
    verify_blind_receipt,
)
from bom_dfm_preflight_mcp.server import BomDfmPreflightMCPServer

__all__ = [
    "BoardConvergenceVerdict",
    "BomDfmPreflightMCPServer",
    "CreditPackActivationResult",
    "DFMSpec",
    "FinishGateDecision",
    "JLCPCBLayerRules",
    "JLCPCB_RULES_BY_LAYER",
    "MeteringConfig",
    "MeteringDecision",
    "MeteringEngine",
    "MeteringStatus",
    "PreflightFinding",
    "PreflightResult",
    "ReceiptVerificationResult",
    "run_bom_dfm_preflight",
    "sign_credit_pack_token",
    "verify_blind_receipt",
]

__version__ = "0.1.0"
