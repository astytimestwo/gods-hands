"""Deterministic transport boundary; cryptographic operations remain real."""

import pytest

from gods_hands.drand_client import DrandClient
from gods_hands.tlock_engine import TLockEngine


@pytest.fixture(autouse=True)
def fresh_signature_cache():
    """Verified signatures are remembered per process; tests must not share them."""
    TLockEngine._verified_signature.cache_clear()


@pytest.fixture(autouse=True)
def offline_vault_transport(request, monkeypatch):
    if not request.module.__name__.split(".")[-1].startswith("test_vault"):
        return
    from tests.test_tlock import QUICKNET_SIGNATURE

    monkeypatch.setattr(
        DrandClient,
        "get_lock_criteria",
        lambda seconds: {
            "target_round": 1000,
            "anchor_round": 900,
            "unlock_timestamp": DrandClient.round_to_time(1000),
        },
    )
    monkeypatch.setattr(DrandClient, "get_latest_round", lambda: {"round": 900})
    monkeypatch.setattr(
        DrandClient, "get_round_signature", lambda number: QUICKNET_SIGNATURE
    )
    monkeypatch.setattr(
        DrandClient,
        "_query_relays",
        lambda *args: pytest.fail("Unexpected network access"),
    )
