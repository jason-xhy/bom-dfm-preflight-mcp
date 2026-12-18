"""Local-first Freemium quota & offline Ed25519-signed credit-pack metering engine."""
from __future__ import annotations

import base64
import json
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

TOKEN_PREFIX = "BDP1"


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def _canonical_token_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    normalized: dict[str, Any] = {
        "token_id": str(payload["token_id"]).strip(),
        "tenant_id": str(payload.get("tenant_id", "*")).strip() or "*",
        "pack_id": str(payload.get("pack_id", "custom")).strip() or "custom",
        "credits": int(payload["credits"]),
    }
    if payload.get("issued_at") is not None:
        normalized["issued_at"] = int(payload["issued_at"])
    if payload.get("expires_at") is not None:
        normalized["expires_at"] = int(payload["expires_at"])
    return normalized


def _canonical_token_bytes(payload: Mapping[str, Any]) -> bytes:
    canonical = _canonical_token_payload(payload)
    return json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_credit_pack_token(
    *,
    private_key_hex: str,
    token_id: str,
    credits: int,
    tenant_id: str = "*",
    pack_id: str = "starter_100",
    issued_at: int | None = None,
    expires_at: int | None = None,
) -> str:
    """Mint an offline Ed25519-signed BDP1 credit-pack activation token."""
    if not token_id.strip():
        raise ValueError("token_id must be non-empty")
    if credits <= 0:
        raise ValueError("credits must be positive")
    payload: dict[str, Any] = {
        "token_id": token_id.strip(),
        "tenant_id": tenant_id.strip() or "*",
        "pack_id": pack_id.strip() or "custom",
        "credits": int(credits),
        "issued_at": int(issued_at) if issued_at is not None else int(time.time()),
    }
    if expires_at is not None:
        payload["expires_at"] = int(expires_at)

    raw_bytes = _canonical_token_bytes(payload)
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex))
    sig = priv.sign(raw_bytes)
    return f"{TOKEN_PREFIX}.{_b64url_encode(raw_bytes)}.{_b64url_encode(sig)}"


@dataclass(frozen=True)
class MeteringConfig:
    """Configuration for the local-first Freemium + offline credit-pack engine."""

    free_tier_limit: int = 25
    state_path: Path | None = None
    upgrade_url: str = "https://bom-dfm-preflight.dev/credits"
    credit_pubkey_hex: str | None = None


@dataclass(frozen=True)
class MeteringStatus:
    """Current quota & credit-pack balance snapshot for a tenant."""

    tenant_id: str
    tier: str
    free_limit: int
    free_used: int
    free_remaining: int
    credit_balance: int
    total_calls: int
    redeemed_tokens: int
    upgrade_pointer: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "tier": self.tier,
            "free_limit": self.free_limit,
            "free_used": self.free_used,
            "free_remaining": self.free_remaining,
            "credit_balance": self.credit_balance,
            "total_calls": self.total_calls,
            "redeemed_tokens": self.redeemed_tokens,
            "upgrade_pointer": self.upgrade_pointer,
        }


@dataclass(frozen=True)
class MeteringDecision:
    """Result of attempting to meter a tool invocation."""

    allowed: bool
    error_code: str | None
    charged_from: str  # "free_tier" | "credit_pack" | "mixed" | "none"
    units_charged: int
    status: MeteringStatus

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "allowed": self.allowed,
            "error_code": self.error_code,
            "charged_from": self.charged_from,
            "units_charged": self.units_charged,
            "status": self.status.to_dict(),
        }
        if not self.allowed:
            payload["upgrade_pointer"] = self.status.upgrade_pointer
        return payload


@dataclass(frozen=True)
class CreditPackActivationResult:
    """Result of verifying and activating an offline Ed25519 credit-pack token."""

    activated: bool
    error_code: str | None
    token_id: str | None
    pack_id: str | None
    credits_added: int
    status: MeteringStatus

    def to_dict(self) -> dict[str, Any]:
        return {
            "activated": self.activated,
            "error_code": self.error_code,
            "token_id": self.token_id,
            "pack_id": self.pack_id,
            "credits_added": self.credits_added,
            "status": self.status.to_dict(),
        }


class MeteringEngine:
    """Deterministic local-first Freemium + offline Ed25519 credit-pack metering engine."""

    def __init__(self, config: MeteringConfig | None = None) -> None:
        self.config = config or MeteringConfig()
        self._tenants: dict[str, dict[str, int]] = {}
        self._redeemed_tokens: dict[str, dict[str, Any]] = {}
        self._load()

    def _upgrade_pointer(self, tenant_id: str) -> dict[str, Any]:
        return {
            "self_serve_url": f"{self.config.upgrade_url}?tenant={tenant_id}",
            "activation_tool": "activate_credit_pack_token",
            "credit_packs": [
                {"pack_id": "starter_100", "credits": 100, "price_usd": 9},
                {"pack_id": "pro_1000", "credits": 1000, "price_usd": 49},
            ],
            "message": (
                "Free tier quota exhausted. Activate an offline Ed25519-signed credit pack "
                "token via activate_credit_pack_token to continue immediately."
            ),
        }

    def _load(self) -> None:
        if self.config.state_path is None:
            return
        p = Path(self.config.state_path)
        if not p.is_file():
            return
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(data, dict):
            return
        if isinstance(data.get("tenants"), dict):
            for tid, rec in data["tenants"].items():
                if isinstance(rec, dict):
                    self._tenants[str(tid)] = {
                        "free_used": int(rec.get("free_used", 0)),
                        "credit_balance": int(rec.get("credit_balance", 0)),
                        "total_calls": int(rec.get("total_calls", 0)),
                    }
        if isinstance(data.get("redeemed_tokens"), dict):
            for tok_id, meta in data["redeemed_tokens"].items():
                if isinstance(meta, dict):
                    self._redeemed_tokens[str(tok_id)] = dict(meta)

    def _save(self) -> None:
        if self.config.state_path is None:
            return
        p = Path(self.config.state_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {
                "tenants": self._tenants,
                "redeemed_tokens": self._redeemed_tokens,
            },
            indent=2,
            sort_keys=True,
        )
        fd, tmp_name = tempfile.mkstemp(dir=str(p.parent), prefix=".metering_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp_name, p)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def _ensure_tenant(self, tenant_id: str) -> dict[str, int]:
        tid = tenant_id.strip() or "default"
        if tid not in self._tenants:
            self._tenants[tid] = {"free_used": 0, "credit_balance": 0, "total_calls": 0}
        return self._tenants[tid]

    def get_status(self, tenant_id: str = "default") -> MeteringStatus:
        tid = tenant_id.strip() or "default"
        rec = self._ensure_tenant(tid)
        free_limit = max(0, int(self.config.free_tier_limit))
        free_used = max(0, int(rec["free_used"]))
        free_remaining = max(0, free_limit - free_used)
        credit_balance = max(0, int(rec["credit_balance"]))
        tier = "credit_pack" if credit_balance > 0 and free_remaining == 0 else "free"
        redeemed_count = sum(
            1 for meta in self._redeemed_tokens.values() if meta.get("tenant_id") == tid
        )
        return MeteringStatus(
            tenant_id=tid,
            tier=tier,
            free_limit=free_limit,
            free_used=free_used,
            free_remaining=free_remaining,
            credit_balance=credit_balance,
            total_calls=int(rec["total_calls"]),
            redeemed_tokens=redeemed_count,
            upgrade_pointer=self._upgrade_pointer(tid),
        )

    def add_credits(self, tenant_id: str = "default", credits: int = 100) -> MeteringStatus:
        if credits <= 0:
            raise ValueError("credits must be positive")
        tid = tenant_id.strip() or "default"
        rec = self._ensure_tenant(tid)
        rec["credit_balance"] += int(credits)
        self._save()
        return self.get_status(tid)

    def activate_credit_pack_token(
        self,
        *,
        token: str,
        tenant_id: str = "default",
        trusted_pubkey_hex: str | None = None,
        now: int | None = None,
    ) -> CreditPackActivationResult:
        """Verify an offline Ed25519-signed BDP1 credit-pack token and credit the tenant."""
        tid = tenant_id.strip() or "default"
        pubkey_hex = (trusted_pubkey_hex or self.config.credit_pubkey_hex or "").strip()
        if not pubkey_hex:
            return CreditPackActivationResult(
                activated=False,
                error_code="TRUSTED_PUBKEY_MISSING",
                token_id=None,
                pack_id=None,
                credits_added=0,
                status=self.get_status(tid),
            )

        parts = str(token).strip().split(".")
        if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
            return CreditPackActivationResult(
                activated=False,
                error_code="MALFORMED_TOKEN",
                token_id=None,
                pack_id=None,
                credits_added=0,
                status=self.get_status(tid),
            )

        try:
            payload_bytes = _b64url_decode(parts[1])
            sig_bytes = _b64url_decode(parts[2])
            raw_payload = json.loads(payload_bytes.decode("utf-8"))
            if not isinstance(raw_payload, Mapping):
                raise ValueError("payload must be a JSON object")
            canonical_payload = _canonical_token_payload(raw_payload)
            canonical_bytes = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        except (ValueError, TypeError, KeyError, json.JSONDecodeError):
            return CreditPackActivationResult(
                activated=False,
                error_code="MALFORMED_TOKEN",
                token_id=None,
                pack_id=None,
                credits_added=0,
                status=self.get_status(tid),
            )

        token_id = canonical_payload["token_id"]
        pack_id = canonical_payload["pack_id"]
        credits = canonical_payload["credits"]
        token_tenant = canonical_payload["tenant_id"]
        expires_at = canonical_payload.get("expires_at")

        if not token_id or credits <= 0:
            return CreditPackActivationResult(
                activated=False,
                error_code="MALFORMED_TOKEN",
                token_id=token_id or None,
                pack_id=pack_id,
                credits_added=0,
                status=self.get_status(tid),
            )

        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey_hex))
            pub.verify(sig_bytes, canonical_bytes)
        except (ValueError, InvalidSignature):
            return CreditPackActivationResult(
                activated=False,
                error_code="INVALID_TOKEN_SIGNATURE",
                token_id=token_id,
                pack_id=pack_id,
                credits_added=0,
                status=self.get_status(tid),
            )

        if token_tenant != "*" and token_tenant != tid:
            return CreditPackActivationResult(
                activated=False,
                error_code="TENANT_MISMATCH",
                token_id=token_id,
                pack_id=pack_id,
                credits_added=0,
                status=self.get_status(tid),
            )

        current_ts = int(now) if now is not None else int(time.time())
        if expires_at is not None and current_ts > int(expires_at):
            return CreditPackActivationResult(
                activated=False,
                error_code="TOKEN_EXPIRED",
                token_id=token_id,
                pack_id=pack_id,
                credits_added=0,
                status=self.get_status(tid),
            )

        if token_id in self._redeemed_tokens:
            return CreditPackActivationResult(
                activated=False,
                error_code="TOKEN_ALREADY_REDEEMED",
                token_id=token_id,
                pack_id=pack_id,
                credits_added=0,
                status=self.get_status(tid),
            )

        rec = self._ensure_tenant(tid)
        rec["credit_balance"] += credits
        self._redeemed_tokens[token_id] = {
            "tenant_id": tid,
            "pack_id": pack_id,
            "credits": credits,
            "redeemed_at": current_ts,
        }
        self._save()
        return CreditPackActivationResult(
            activated=True,
            error_code=None,
            token_id=token_id,
            pack_id=pack_id,
            credits_added=credits,
            status=self.get_status(tid),
        )

    def consume(self, tenant_id: str = "default", *, units: int = 1) -> MeteringDecision:
        if units <= 0:
            raise ValueError("units must be positive")
        tid = tenant_id.strip() or "default"
        rec = self._ensure_tenant(tid)
        free_limit = max(0, int(self.config.free_tier_limit))
        free_remaining = max(0, free_limit - rec["free_used"])
        credit_balance = max(0, rec["credit_balance"])

        if free_remaining + credit_balance < units:
            return MeteringDecision(
                allowed=False,
                error_code="QUOTA_EXCEEDED",
                charged_from="none",
                units_charged=0,
                status=self.get_status(tid),
            )

        if free_remaining >= units:
            rec["free_used"] += units
            charged_from = "free_tier"
        elif free_remaining > 0:
            remainder = units - free_remaining
            rec["free_used"] += free_remaining
            rec["credit_balance"] -= remainder
            charged_from = "mixed"
        else:
            rec["credit_balance"] -= units
            charged_from = "credit_pack"

        rec["total_calls"] += 1
        self._save()
        return MeteringDecision(
            allowed=True,
            error_code=None,
            charged_from=charged_from,
            units_charged=units,
            status=self.get_status(tid),
        )
