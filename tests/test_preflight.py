"""Unit tests for deterministic BOM (CSV/JSON) & JLCPCB DFM preflight engine."""
from __future__ import annotations

import json

from bom_dfm_preflight_mcp.preflight import DFMSpec, run_bom_dfm_preflight


def test_clean_csv_bom_and_4layer_dfm_passes() -> None:
    bom_csv = (
        "Designator,Quantity,MPN,LCSC\n"
        "R1 R2,2,RC0603FR-0710KL,C25804\n"
        "C1,1,CL10B104KB8NNNC,C1591\n"
    )
    res = run_bom_dfm_preflight(
        bom_data=bom_csv,
        dfm_spec=DFMSpec(
            board_id="sensor-rev2",
            layer_count=4,
            min_trace_width_mm=0.10,
            min_clearance_mm=0.10,
            min_via_drill_mm=0.20,
            min_annular_ring_mm=0.10,
            drc_errors=0,
            unrouted_nets=0,
        ),
    )
    assert res.passed is True
    assert res.bom_items_checked == 2
    assert res.error_count == 0
    assert res.warning_count == 0
    assert res.finish_decision.verdict_code == "FINISH_APPROVED"
    assert res.board_convergence.converged is True
    assert len(res.evidence_digests["bom_dfm_preflight_snapshot"]) == 64
    assert len(res.evidence_digests["easyeda_drc_snapshot"]) == 64


def test_bom_001_invalid_and_empty_inputs() -> None:
    for bad_input, fmt in [
        ("", "auto"),
        ("{not valid json", "json"),
        ([], "auto"),
        ({"unrelated": []}, "auto"),
        ("Designator,Quantity,MPN,LCSC\n", "csv"),
        ("R1,1,MPN1,C1", "yaml"),
    ]:
        res = run_bom_dfm_preflight(bom_data=bad_input, bom_format=fmt)
        assert res.passed is False
        assert any(f.rule_id == "BOM-001" and f.severity == "ERROR" for f in res.findings)
        assert res.finish_decision.verdict_code == "FINISH_BLOCKED_OMISSION"
        assert "bom_valid" in res.finish_decision.missing_obligations


def test_bom_002_to_007_rules_json_input() -> None:
    bom_items = [
        {"ref": "R1", "qty": 1, "mpn": "RES-10K", "lcsc": "C100"},
        {"ref": "R1", "qty": 0, "mpn": "", "lcsc": ""},  # BOM-002 dup, BOM-004 qty<=0, BOM-005 missing both
        {"ref": "", "qty": "abc", "mpn": "CAP-1U"},  # BOM-003 missing ref, BOM-004 bad qty, BOM-006 missing lcsc
        {"ref": "U1", "qty": 1, "lcsc": "C200"},  # BOM-007 missing mpn (warning only)
    ]
    res = run_bom_dfm_preflight(bom_data=json.dumps({"items": bom_items}))
    rule_ids = {f.rule_id for f in res.findings}
    assert {"BOM-002", "BOM-003", "BOM-004", "BOM-005", "BOM-006", "BOM-007"}.issubset(rule_ids)
    assert res.passed is False
    assert res.warning_count == 2
    assert res.error_count >= 5


def test_bom_warnings_only_still_passes_finish_gate() -> None:
    bom_items = [
        {"designator": "R1", "quantity": 1, "mpn": "RC0603FR-0710KL"},  # BOM-006 warning
        {"designator": "C1", "quantity": 1, "lcsc": "C1591"},  # BOM-007 warning
    ]
    res = run_bom_dfm_preflight(bom_data=bom_items)
    assert res.passed is True
    assert res.error_count == 0
    assert res.warning_count == 2
    assert res.finish_decision.verdict_code == "FINISH_APPROVED"


def test_dfm_000_unsupported_layer_count() -> None:
    res = run_bom_dfm_preflight(dfm_spec={"board_id": "odd-board", "layer_count": 3})
    assert res.passed is False
    assert any(f.rule_id == "DFM-000" for f in res.findings)
    assert "dfm_valid" in res.finish_decision.missing_obligations


def test_dfm_001_to_006_violations_and_6layer_rules() -> None:
    # 6-layer allows 0.090 trace/clearance, 0.15 drill, 0.10 annular ring
    res_6l_ok = run_bom_dfm_preflight(
        dfm_spec={
            "board_id": "six-layer-ok",
            "layer_count": 6,
            "min_trace_width_mm": 0.090,
            "min_clearance_mm": 0.090,
            "min_via_drill_mm": 0.15,
            "min_annular_ring_mm": 0.10,
        }
    )
    assert res_6l_ok.passed is True

    # 2-layer violations across all DFM-001..DFM-006
    res_fail = run_bom_dfm_preflight(
        dfm_spec={
            "board_id": "two-layer-fail",
            "layer_count": 2,
            "min_trace_width_mm": 0.10,
            "min_clearance_mm": 0.10,
            "min_via_drill_mm": 0.20,
            "min_annular_ring_mm": 0.10,
            "drc_errors": 2,
            "unrouted_nets": 1,
        }
    )
    rule_ids = {f.rule_id for f in res_fail.findings}
    assert {"DFM-001", "DFM-002", "DFM-003", "DFM-004", "DFM-005", "DFM-006"} == rule_ids
    assert res_fail.passed is False
    assert res_fail.board_convergence.converged is False
    assert set(res_fail.finish_decision.missing_obligations) == {
        "dfm_valid",
        "drc_zero",
        "routing_100pct",
    }
