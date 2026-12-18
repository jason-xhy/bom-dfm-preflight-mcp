"""Deterministic BOM (CSV/JSON) & JLCPCB/EasyEDA DFM preflight checker."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from dataclasses import asdict, dataclass
from typing import Any, Mapping, Sequence


@dataclass(frozen=True)
class JLCPCBLayerRules:
    """Minimum manufacturing capabilities (in mm) for JLCPCB standard PCB process."""

    layer_count: int
    min_trace_width_mm: float
    min_clearance_mm: float
    min_via_drill_mm: float
    min_annular_ring_mm: float


JLCPCB_RULES_BY_LAYER: dict[int, JLCPCBLayerRules] = {
    2: JLCPCBLayerRules(
        layer_count=2,
        min_trace_width_mm=0.127,
        min_clearance_mm=0.127,
        min_via_drill_mm=0.30,
        min_annular_ring_mm=0.13,
    ),
    4: JLCPCBLayerRules(
        layer_count=4,
        min_trace_width_mm=0.090,
        min_clearance_mm=0.090,
        min_via_drill_mm=0.20,
        min_annular_ring_mm=0.10,
    ),
    6: JLCPCBLayerRules(
        layer_count=6,
        min_trace_width_mm=0.090,
        min_clearance_mm=0.090,
        min_via_drill_mm=0.15,
        min_annular_ring_mm=0.10,
    ),
}


@dataclass(frozen=True)
class DFMSpec:
    """Board geometry and DRC telemetry submitted for JLCPCB/EasyEDA DFM preflight."""

    board_id: str = "board-default"
    layer_count: int = 2
    min_trace_width_mm: float = 0.15
    min_clearance_mm: float = 0.15
    min_via_drill_mm: float = 0.30
    min_annular_ring_mm: float = 0.15
    drc_errors: int = 0
    unrouted_nets: int = 0


@dataclass(frozen=True)
class PreflightFinding:
    """Deterministic BOM or DFM preflight finding."""

    rule_id: str
    severity: str  # "ERROR" | "WARNING"
    category: str  # "BOM" | "DFM"
    location: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class FinishGateDecision:
    """Deterministic gate verdict preventing completion when required checks fail."""

    passed: bool
    missing_slots: tuple[str, ...]
    missing_obligations: tuple[str, ...]
    verdict_code: str


@dataclass(frozen=True)
class BoardConvergenceVerdict:
    """DRC and routing convergence verdict for the target board."""

    converged: bool
    drc_errors: int
    unrouted_nets: int
    finish_decision: FinishGateDecision


@dataclass(frozen=True)
class PreflightResult:
    """Complete deterministic BOM + DFM preflight report with FinishGateDecision."""

    passed: bool
    board_id: str
    layer_count: int
    bom_items_checked: int
    error_count: int
    warning_count: int
    findings: tuple[PreflightFinding, ...]
    finish_decision: FinishGateDecision
    board_convergence: BoardConvergenceVerdict
    evidence_digests: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "board_id": self.board_id,
            "layer_count": self.layer_count,
            "bom_items_checked": self.bom_items_checked,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "findings": [f.to_dict() for f in self.findings],
            "finish_decision": {
                "passed": self.finish_decision.passed,
                "missing_slots": list(self.finish_decision.missing_slots),
                "missing_obligations": list(self.finish_decision.missing_obligations),
                "verdict_code": self.finish_decision.verdict_code,
            },
            "board_convergence": {
                "converged": self.board_convergence.converged,
                "drc_errors": self.board_convergence.drc_errors,
                "unrouted_nets": self.board_convergence.unrouted_nets,
                "verdict_code": self.board_convergence.finish_decision.verdict_code,
            },
            "evidence_digests": dict(self.evidence_digests),
        }


_DESIGNATOR_ALIASES = ("designator", "designators", "ref", "reference", "references", "refdes")
_MPN_ALIASES = ("mpn", "manufacturer_part_number", "mfg_part", "part_number", "pn")
_LCSC_ALIASES = ("lcsc", "lcsc_part", "lcsc_id", "lcsc_part_number", "supplier_part")
_QTY_ALIASES = ("quantity", "qty", "count")

_REQUIRED_SLOTS = ("bom_dfm_preflight_snapshot", "easyeda_drc_snapshot")
_REQUIRED_OBLIGATIONS = ("bom_valid", "dfm_valid", "drc_zero", "routing_100pct")


def _sha256_canonical(payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


def _evaluate_gate(
    *,
    present_slots: Sequence[str],
    required_slots: Sequence[str],
    completed_obligations: Sequence[str],
    required_obligations: Sequence[str],
) -> FinishGateDecision:
    slot_set = set(present_slots)
    obl_set = set(completed_obligations)
    missing_slots = tuple(s for s in sorted(set(required_slots)) if s not in slot_set)
    missing_obligations = tuple(o for o in sorted(set(required_obligations)) if o not in obl_set)
    if missing_slots or missing_obligations:
        return FinishGateDecision(
            passed=False,
            missing_slots=missing_slots,
            missing_obligations=missing_obligations,
            verdict_code="FINISH_BLOCKED_OMISSION",
        )
    return FinishGateDecision(
        passed=True,
        missing_slots=(),
        missing_obligations=(),
        verdict_code="FINISH_APPROVED",
    )


def _evaluate_board_convergence(*, drc_errors: int, unrouted_nets: int) -> BoardConvergenceVerdict:
    completed = ("drc_zero", "routing_100pct") if drc_errors == 0 and unrouted_nets == 0 else ()
    decision = _evaluate_gate(
        present_slots=("easyeda_drc_snapshot",),
        required_slots=("easyeda_drc_snapshot",),
        completed_obligations=completed,
        required_obligations=("drc_zero", "routing_100pct"),
    )
    return BoardConvergenceVerdict(
        converged=decision.passed,
        drc_errors=drc_errors,
        unrouted_nets=unrouted_nets,
        finish_decision=decision,
    )


def _extract_field(row: Mapping[str, Any], aliases: Sequence[str]) -> Any:
    normalized = {str(k).strip().lower(): v for k, v in row.items()}
    for alias in aliases:
        if alias in normalized:
            return normalized[alias]
    return None


def _parse_bom_rows(
    bom_data: str | Sequence[Mapping[str, Any]] | Mapping[str, Any] | None,
    bom_format: str = "auto",
) -> tuple[list[Mapping[str, Any]], list[PreflightFinding]]:
    findings: list[PreflightFinding] = []
    if bom_data is None:
        return [], findings

    if isinstance(bom_data, Sequence) and not isinstance(bom_data, (str, bytes)):
        rows = [dict(r) for r in bom_data if isinstance(r, Mapping)]
        if not rows:
            findings.append(
                PreflightFinding("BOM-001", "ERROR", "BOM", "bom", "BOM list is empty or contains no valid rows.")
            )
        return rows, findings

    if isinstance(bom_data, Mapping):
        raw_items = bom_data.get("items") if "items" in bom_data else bom_data.get("bom")
        if isinstance(raw_items, Sequence) and not isinstance(raw_items, (str, bytes)):
            rows = [dict(r) for r in raw_items if isinstance(r, Mapping)]
            if not rows:
                findings.append(
                    PreflightFinding("BOM-001", "ERROR", "BOM", "bom", "BOM mapping contains no component rows.")
                )
            return rows, findings
        findings.append(
            PreflightFinding("BOM-001", "ERROR", "BOM", "bom", "BOM mapping must contain an 'items' or 'bom' list.")
        )
        return [], findings

    text = str(bom_data).strip()
    if not text:
        findings.append(PreflightFinding("BOM-001", "ERROR", "BOM", "bom", "BOM input is empty."))
        return [], findings

    fmt = bom_format.strip().lower()
    if fmt == "auto":
        fmt = "json" if text[0] in ("{", "[") else "csv"

    if fmt == "json":
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            findings.append(PreflightFinding("BOM-001", "ERROR", "BOM", "bom", f"Invalid JSON BOM: {exc}"))
            return [], findings
        return _parse_bom_rows(parsed, bom_format="json")

    if fmt == "csv":
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames:
            findings.append(PreflightFinding("BOM-001", "ERROR", "BOM", "bom", "CSV BOM is missing a header row."))
            return [], findings
        rows = [dict(r) for r in reader]
        if not rows:
            findings.append(PreflightFinding("BOM-001", "ERROR", "BOM", "bom", "CSV BOM contains no component rows."))
        return rows, findings

    findings.append(PreflightFinding("BOM-001", "ERROR", "BOM", "bom", f"Unsupported BOM format: {bom_format}"))
    return [], findings


def _check_bom(
    bom_data: str | Sequence[Mapping[str, Any]] | Mapping[str, Any] | None,
    bom_format: str,
) -> tuple[int, list[PreflightFinding]]:
    rows, findings = _parse_bom_rows(bom_data, bom_format=bom_format)
    seen_designators: dict[str, int] = {}

    for idx, row in enumerate(rows, start=1):
        row_loc = f"row:{idx}"
        raw_des = _extract_field(row, _DESIGNATOR_ALIASES)
        des_str = str(raw_des).strip() if raw_des is not None else ""
        if not des_str:
            findings.append(PreflightFinding("BOM-003", "ERROR", "BOM", row_loc, "Missing component designator."))
        else:
            tokens = [tok.strip() for tok in re.split(r"[,;\s]+", des_str) if tok.strip()]
            for tok in tokens:
                norm_tok = tok.upper()
                if norm_tok in seen_designators:
                    findings.append(
                        PreflightFinding(
                            "BOM-002",
                            "ERROR",
                            "BOM",
                            f"{row_loc}:{tok}",
                            f"Duplicate designator '{tok}' (first seen at row {seen_designators[norm_tok]}).",
                        )
                    )
                else:
                    seen_designators[norm_tok] = idx

        raw_qty = _extract_field(row, _QTY_ALIASES)
        if raw_qty is None or str(raw_qty).strip() == "":
            findings.append(PreflightFinding("BOM-004", "ERROR", "BOM", row_loc, "Missing component quantity."))
        else:
            try:
                qty_val = int(str(raw_qty).strip())
                if qty_val <= 0:
                    findings.append(
                        PreflightFinding(
                            "BOM-004",
                            "ERROR",
                            "BOM",
                            row_loc,
                            f"Quantity must be a positive integer, got {qty_val}.",
                        )
                    )
            except (TypeError, ValueError):
                findings.append(
                    PreflightFinding(
                        "BOM-004",
                        "ERROR",
                        "BOM",
                        row_loc,
                        f"Invalid non-integer quantity: {raw_qty!r}.",
                    )
                )

        raw_mpn = _extract_field(row, _MPN_ALIASES)
        raw_lcsc = _extract_field(row, _LCSC_ALIASES)
        mpn_str = str(raw_mpn).strip() if raw_mpn is not None else ""
        lcsc_str = str(raw_lcsc).strip() if raw_lcsc is not None else ""

        if not mpn_str and not lcsc_str:
            findings.append(
                PreflightFinding(
                    "BOM-005",
                    "ERROR",
                    "BOM",
                    row_loc,
                    "Missing both MPN and LCSC part ID; part cannot be sourced.",
                )
            )
        elif not lcsc_str:
            findings.append(
                PreflightFinding(
                    "BOM-006",
                    "WARNING",
                    "BOM",
                    row_loc,
                    "Missing LCSC part ID (MPN present; manual JLCPCB SMT matching required).",
                )
            )
        elif not mpn_str:
            findings.append(
                PreflightFinding(
                    "BOM-007",
                    "WARNING",
                    "BOM",
                    row_loc,
                    "Missing MPN (LCSC part ID present).",
                )
            )

    return len(rows), findings


def _check_dfm(spec: DFMSpec) -> list[PreflightFinding]:
    findings: list[PreflightFinding] = []
    rules = JLCPCB_RULES_BY_LAYER.get(spec.layer_count)
    if rules is None:
        findings.append(
            PreflightFinding(
                "DFM-000",
                "ERROR",
                "DFM",
                f"board:{spec.board_id}",
                f"Unsupported JLCPCB layer count {spec.layer_count}; supported: {sorted(JLCPCB_RULES_BY_LAYER)}.",
            )
        )
        return findings

    checks = (
        ("DFM-001", "trace_width_mm", spec.min_trace_width_mm, rules.min_trace_width_mm, "Trace width"),
        ("DFM-002", "clearance_mm", spec.min_clearance_mm, rules.min_clearance_mm, "Trace clearance"),
        ("DFM-003", "via_drill_mm", spec.min_via_drill_mm, rules.min_via_drill_mm, "Via drill diameter"),
        ("DFM-004", "annular_ring_mm", spec.min_annular_ring_mm, rules.min_annular_ring_mm, "Via annular ring"),
    )
    for rule_id, loc, actual, minimum, label in checks:
        if actual < minimum:
            findings.append(
                PreflightFinding(
                    rule_id,
                    "ERROR",
                    "DFM",
                    loc,
                    f"{label} {actual:.3f} mm is below JLCPCB {spec.layer_count}-layer minimum {minimum:.3f} mm.",
                )
            )

    if spec.drc_errors != 0:
        findings.append(
            PreflightFinding(
                "DFM-005",
                "ERROR",
                "DFM",
                "drc_errors",
                f"Board has {spec.drc_errors} unresolved DRC error(s).",
            )
        )
    if spec.unrouted_nets != 0:
        findings.append(
            PreflightFinding(
                "DFM-006",
                "ERROR",
                "DFM",
                "unrouted_nets",
                f"Board has {spec.unrouted_nets} unrouted net(s).",
            )
        )
    return findings


def run_bom_dfm_preflight(
    *,
    bom_data: str | Sequence[Mapping[str, Any]] | Mapping[str, Any] | None = None,
    bom_format: str = "auto",
    dfm_spec: DFMSpec | Mapping[str, Any] | None = None,
) -> PreflightResult:
    """Run deterministic BOM + JLCPCB/EasyEDA DFM preflight and evaluate FinishGateDecision."""
    if dfm_spec is None:
        spec = DFMSpec()
    elif isinstance(dfm_spec, DFMSpec):
        spec = dfm_spec
    else:
        spec = DFMSpec(
            board_id=str(dfm_spec.get("board_id", "board-default")),
            layer_count=int(dfm_spec.get("layer_count", 2)),
            min_trace_width_mm=float(dfm_spec.get("min_trace_width_mm", 0.15)),
            min_clearance_mm=float(dfm_spec.get("min_clearance_mm", 0.15)),
            min_via_drill_mm=float(dfm_spec.get("min_via_drill_mm", 0.30)),
            min_annular_ring_mm=float(dfm_spec.get("min_annular_ring_mm", 0.15)),
            drc_errors=int(dfm_spec.get("drc_errors", 0)),
            unrouted_nets=int(dfm_spec.get("unrouted_nets", 0)),
        )

    bom_count, bom_findings = _check_bom(bom_data, bom_format=bom_format)
    dfm_findings = _check_dfm(spec)
    all_findings = tuple(sorted([*bom_findings, *dfm_findings], key=lambda f: (f.rule_id, f.location, f.message)))

    board_convergence = _evaluate_board_convergence(
        drc_errors=spec.drc_errors,
        unrouted_nets=spec.unrouted_nets,
    )

    bom_has_error = any(f.category == "BOM" and f.severity == "ERROR" for f in all_findings)
    dfm_has_error = any(f.category == "DFM" and f.severity == "ERROR" for f in all_findings)

    preflight_summary = {
        "board_id": spec.board_id,
        "layer_count": spec.layer_count,
        "bom_items_checked": bom_count,
        "bom_has_error": bom_has_error,
        "dfm_has_error": dfm_has_error,
        "drc_errors": spec.drc_errors,
        "unrouted_nets": spec.unrouted_nets,
    }
    drc_summary = {
        "board_id": spec.board_id,
        "drc_errors": spec.drc_errors,
        "unrouted_nets": spec.unrouted_nets,
    }
    evidence_digests = {
        "bom_dfm_preflight_snapshot": _sha256_canonical(preflight_summary),
        "easyeda_drc_snapshot": _sha256_canonical(drc_summary),
    }

    completed: list[str] = []
    if not bom_has_error:
        completed.append("bom_valid")
    if not dfm_has_error:
        completed.append("dfm_valid")
    if board_convergence.converged:
        completed.extend(("drc_zero", "routing_100pct"))

    finish_decision = _evaluate_gate(
        present_slots=_REQUIRED_SLOTS,
        required_slots=_REQUIRED_SLOTS,
        completed_obligations=completed,
        required_obligations=_REQUIRED_OBLIGATIONS,
    )

    error_count = sum(1 for f in all_findings if f.severity == "ERROR")
    warning_count = sum(1 for f in all_findings if f.severity == "WARNING")

    return PreflightResult(
        passed=finish_decision.passed,
        board_id=spec.board_id,
        layer_count=spec.layer_count,
        bom_items_checked=bom_count,
        error_count=error_count,
        warning_count=warning_count,
        findings=all_findings,
        finish_decision=finish_decision,
        board_convergence=board_convergence,
        evidence_digests=evidence_digests,
    )
