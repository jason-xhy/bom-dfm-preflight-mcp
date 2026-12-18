"""Unit tests for local Freemium & offline Ed25519-signed credit-pack metering."""
from __future__ import annotations

import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from bom_dfm_preflight_mcp.metering import (
    MeteringConfig,
    MeteringEngine,
    sign_credit_pack_token,
)


def _generate_keypair_hex() -> tuple[str, str]:
    priv = Ed25519PrivateKey.generate()
    priv_hex = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
    pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return priv_hex, pub_hex


def test_free_tier_exhaustion_and_offline_credit_pack_unlock(tmp_path: Path) -> None:
    priv_hex, pub_hex = _generate_keypair_hex()
    state_file = tmp_path / "metering.json"

    engine = MeteringEngine(
        MeteringConfig(free_tier_limit=2, state_path=state_file, credit_pubkey_hex=pub_hex)
    )
    assert engine.consume("acme").charged_from == "free_tier"
    assert engine.consume("acme").charged_from == "free_tier"

    blocked = engine.consume("acme")
    assert blocked.allowed is False
    assert blocked.error_code == "QUOTA_EXCEEDED"
    assert blocked.status.free_remaining == 0

    token = sign_credit_pack_token(
        private_key_hex=priv_hex,
        token_id="cpk_acme_001",
        credits=100,
        tenant_id="acme",
        pack_id="starter_100",
    )
    act = engine.activate_credit_pack_token(token=token, tenant_id="acme")
    assert act.activated is True
    assert act.error_code is None
    assert act.credits_added == 100
    assert act.status.credit_balance == 100
    assert act.status.tier == "credit_pack"
    assert act.status.redeemed_tokens == 1

    # Replay of the same token must be rejected
    replay = engine.activate_credit_pack_token(token=token, tenant_id="acme")
    assert replay.activated is False
    assert replay.error_code == "TOKEN_ALREADY_REDEEMED"

    # Reload from disk and verify persistence
    reloaded = MeteringEngine(
        MeteringConfig(free_tier_limit=2, state_path=state_file, credit_pubkey_hex=pub_hex)
    )
    resumed = reloaded.consume("acme")
    assert resumed.allowed is True
    assert resumed.charged_from == "credit_pack"
    assert resumed.status.credit_balance == 99
    assert reloaded.activate_credit_pack_token(token=token, tenant_id="acme").error_code == "TOKEN_ALREADY_REDEEMED"


def test_credit_pack_token_validation_errors() -> None:
    priv_hex, pub_hex = _generate_keypair_hex()
    _, other_pub_hex = _generate_keypair_hex()
    engine = MeteringEngine(MeteringConfig(free_tier_limit=5, credit_pubkey_hex=pub_hex))

    # Wrong public key
    tok = sign_credit_pack_token(private_key_hex=priv_hex, token_id="cpk_1", credits=50, tenant_id="t1")
    bad_sig = engine.activate_credit_pack_token(token=tok, tenant_id="t1", trusted_pubkey_hex=other_pub_hex)
    assert bad_sig.activated is False
    assert bad_sig.error_code == "INVALID_TOKEN_SIGNATURE"

    # Tenant mismatch
    wrong_tenant = engine.activate_credit_pack_token(token=tok, tenant_id="t2")
    assert wrong_tenant.activated is False
    assert wrong_tenant.error_code == "TENANT_MISMATCH"

    # Expired token
    expired_tok = sign_credit_pack_token(
        private_key_hex=priv_hex,
        token_id="cpk_exp",
        credits=50,
        tenant_id="*",
        expires_at=int(time.time()) - 60,
    )
    expired_res = engine.activate_credit_pack_token(token=expired_tok, tenant_id="t2")
    assert expired_res.activated is False
    assert expired_res.error_code == "TOKEN_EXPIRED"

    # Malformed token
    malformed = engine.activate_credit_pack_token(token="not-a-bdp1-token", tenant_id="t2")
    assert malformed.activated is False
    assert malformed.error_code == "MALFORMED_TOKEN"
