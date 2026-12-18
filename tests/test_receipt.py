"""Unit tests for Ed25519 blind receipt & SHA-256 artifact digest verification."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from bom_dfm_preflight_mcp.receipt import verify_blind_receipt


def _make_signed_receipt(
    *,
    auto_activate_allowed: bool = False,
    admitted: bool = True,
    safety_violations: int = 0,
    skipped_tests: int = 0,
    artifact_sha256: str | None = None,
) -> tuple[dict[str, object], str]:
    priv = Ed25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    payload = {
        "proposal_id": "prop-pcb-001",
        "ab_count": 4,
        "ba_count": 4,
        "net_gain": 0.25,
        "safety_violations": safety_violations,
        "skipped_tests": skipped_tests,
        "admitted": admitted,
        "auto_activate_allowed": auto_activate_allowed,
        "fold_sha256": "a" * 64,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_hex = priv.sign(canonical).hex()
    receipt: dict[str, object] = {
        **payload,
        "public_key_hex": pub_hex,
        "signature_hex": sig_hex,
    }
    if artifact_sha256 is not None:
        receipt["artifact_sha256"] = artifact_sha256
    return receipt, pub_hex


def test_valid_blind_receipt_and_utf8_digest() -> None:
    artifact = "bom-export-v1\nR1,1,RC0603,C25804\n"
    digest = hashlib.sha256(artifact.encode("utf-8")).hexdigest()
    receipt, pub_hex = _make_signed_receipt(artifact_sha256=digest)

    res = verify_blind_receipt(receipt, trusted_pubkey_hex=pub_hex, artifact_utf8=artifact)
    assert res.verified is True
    assert res.signature_valid is True
    assert res.auto_activate_allowed is False
    assert res.artifact_digest_checked is True
    assert res.artifact_digest_valid is True
    assert res.computed_artifact_sha256 == digest
    assert "RECEIPT_VERIFIED" in res.reason_codes


def test_auto_activate_allowed_true_is_rejected() -> None:
    receipt, pub_hex = _make_signed_receipt(auto_activate_allowed=True)
    res = verify_blind_receipt(receipt, trusted_pubkey_hex=pub_hex)
    assert res.verified is False
    assert res.signature_valid is False
    assert "AUTO_ACTIVATE_FORBIDDEN" in res.reason_codes


def test_not_admitted_and_tampered_signature_rejected() -> None:
    receipt, pub_hex = _make_signed_receipt(admitted=False)
    res_not_admitted = verify_blind_receipt(receipt, trusted_pubkey_hex=pub_hex)
    assert res_not_admitted.verified is False
    assert "RECEIPT_NOT_ADMITTED" in res_not_admitted.reason_codes

    valid_receipt, pub_hex2 = _make_signed_receipt()
    valid_receipt["net_gain"] = 0.99  # tamper after signing
    res_tampered = verify_blind_receipt(valid_receipt, trusted_pubkey_hex=pub_hex2)
    assert res_tampered.verified is False
    assert "INVALID_SIGNATURE_OR_POLICY" in res_tampered.reason_codes


def test_artifact_file_digest_check_and_mismatch(tmp_path: Path) -> None:
    gerber = tmp_path / "board.gbr"
    gerber.write_bytes(b"G04 Gerber sample*\nM02*\n")
    digest = hashlib.sha256(gerber.read_bytes()).hexdigest()
    receipt, pub_hex = _make_signed_receipt(artifact_sha256=digest)

    ok = verify_blind_receipt(receipt, trusted_pubkey_hex=pub_hex, artifact_path=gerber)
    assert ok.verified is True
    assert ok.artifact_digest_valid is True

    mismatch = verify_blind_receipt(
        receipt,
        trusted_pubkey_hex=pub_hex,
        expected_artifact_sha256="0" * 64,
        artifact_path=gerber,
    )
    assert mismatch.verified is False
    assert mismatch.artifact_digest_valid is False
    assert "ARTIFACT_SHA256_MISMATCH" in mismatch.reason_codes
