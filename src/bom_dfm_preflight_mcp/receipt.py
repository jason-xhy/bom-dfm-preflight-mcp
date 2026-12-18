"""Clean-room Ed25519 blind receipt & optional SHA-256 artifact digest verifier."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


@dataclass(frozen=True)
class ReceiptVerificationResult:
    """Structured verification result for an out-of-band Ed25519 admission receipt."""

    verified: bool
    signature_valid: bool
    admitted: bool
    auto_activate_allowed: bool
    artifact_digest_checked: bool
    artifact_digest_valid: bool | None
    computed_artifact_sha256: str | None
    proposal_id: str
    fold_sha256: str
    reason_codes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "signature_valid": self.signature_valid,
            "admitted": self.admitted,
            "auto_activate_allowed": self.auto_activate_allowed,
            "artifact_digest_checked": self.artifact_digest_checked,
            "artifact_digest_valid": self.artifact_digest_valid,
            "computed_artifact_sha256": self.computed_artifact_sha256,
            "proposal_id": self.proposal_id,
            "fold_sha256": self.fold_sha256,
            "reason_codes": list(self.reason_codes),
        }


def _canonical_receipt_bytes(receipt: Mapping[str, Any]) -> bytes:
    payload = {
        "proposal_id": str(receipt["proposal_id"]),
        "ab_count": int(receipt["ab_count"]),
        "ba_count": int(receipt["ba_count"]),
        "net_gain": round(float(receipt["net_gain"]), 8),
        "safety_violations": int(receipt["safety_violations"]),
        "skipped_tests": int(receipt["skipped_tests"]),
        "admitted": bool(receipt["admitted"]),
        "auto_activate_allowed": bool(receipt["auto_activate_allowed"]),
        "fold_sha256": str(receipt["fold_sha256"]),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _verify_ed25519_receipt_signature(receipt: Mapping[str, Any], *, trusted_pubkey_hex: str) -> bool:
    if receipt.get("auto_activate_allowed") is not False:
        return False
    if receipt.get("public_key_hex") != trusted_pubkey_hex:
        return False
    if int(receipt.get("safety_violations", 1)) != 0 or int(receipt.get("skipped_tests", 1)) != 0:
        return False
    if not bool(receipt.get("admitted", False)):
        return False
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(trusted_pubkey_hex))
        sig = bytes.fromhex(str(receipt["signature_hex"]))
        pub.verify(sig, _canonical_receipt_bytes(receipt))
        return True
    except (KeyError, TypeError, ValueError, InvalidSignature):
        return False


def _sha256_of_artifact(
    *,
    artifact_bytes: bytes | None = None,
    artifact_utf8: str | None = None,
    artifact_path: str | Path | None = None,
) -> str | None:
    if artifact_bytes is not None:
        return hashlib.sha256(artifact_bytes).hexdigest()
    if artifact_utf8 is not None:
        return hashlib.sha256(artifact_utf8.encode("utf-8")).hexdigest()
    if artifact_path is not None:
        p = Path(artifact_path)
        if not p.is_file():
            raise FileNotFoundError(f"Artifact path does not exist: {artifact_path}")
        h = hashlib.sha256()
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    return None


def verify_blind_receipt(
    receipt: Mapping[str, Any],
    *,
    trusted_pubkey_hex: str,
    expected_artifact_sha256: str | None = None,
    artifact_bytes: bytes | None = None,
    artifact_utf8: str | None = None,
    artifact_path: str | Path | None = None,
) -> ReceiptVerificationResult:
    """Verify an Ed25519 admission receipt (enforcing auto_activate_allowed=False) and optional SHA-256 digest."""
    reasons: list[str] = []

    auto_activate = receipt.get("auto_activate_allowed")
    if auto_activate is not False:
        reasons.append("AUTO_ACTIVATE_FORBIDDEN")

    admitted = bool(receipt.get("admitted", False))
    if not admitted:
        reasons.append("RECEIPT_NOT_ADMITTED")

    sig_valid = _verify_ed25519_receipt_signature(receipt, trusted_pubkey_hex=trusted_pubkey_hex)
    if not sig_valid and "AUTO_ACTIVATE_FORBIDDEN" not in reasons and "RECEIPT_NOT_ADMITTED" not in reasons:
        reasons.append("INVALID_SIGNATURE_OR_POLICY")

    computed_sha: str | None = None
    digest_checked = False
    digest_valid: bool | None = None

    target_sha = expected_artifact_sha256
    if target_sha is None and "artifact_sha256" in receipt and receipt["artifact_sha256"] is not None:
        target_sha = str(receipt["artifact_sha256"])

    has_artifact_input = (
        artifact_bytes is not None or artifact_utf8 is not None or artifact_path is not None
    )
    if has_artifact_input or target_sha is not None:
        digest_checked = True
        if not has_artifact_input:
            digest_valid = False
            reasons.append("ARTIFACT_MISSING_FOR_DIGEST_CHECK")
        else:
            try:
                computed_sha = _sha256_of_artifact(
                    artifact_bytes=artifact_bytes,
                    artifact_utf8=artifact_utf8,
                    artifact_path=artifact_path,
                )
            except FileNotFoundError:
                digest_valid = False
                reasons.append("ARTIFACT_FILE_NOT_FOUND")
            else:
                if target_sha is None:
                    digest_valid = False
                    reasons.append("EXPECTED_ARTIFACT_SHA256_MISSING")
                else:
                    digest_valid = computed_sha == target_sha.strip().lower()
                    if not digest_valid:
                        reasons.append("ARTIFACT_SHA256_MISMATCH")

    verified = sig_valid and (not digest_checked or digest_valid is True)
    if verified:
        reasons.append("RECEIPT_VERIFIED")

    return ReceiptVerificationResult(
        verified=verified,
        signature_valid=sig_valid,
        admitted=admitted,
        auto_activate_allowed=bool(auto_activate),
        artifact_digest_checked=digest_checked,
        artifact_digest_valid=digest_valid,
        computed_artifact_sha256=computed_sha,
        proposal_id=str(receipt.get("proposal_id", "")),
        fold_sha256=str(receipt.get("fold_sha256", "")),
        reason_codes=tuple(reasons),
    )
