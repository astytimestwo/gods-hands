"""Legacy recovery and failure boundaries that can otherwise strand data."""

import base64
import json

import pytest
from cryptography.fernet import Fernet

from gods_hands import tlock_engine as te
from gods_hands.tlock_engine import TLockEngine as Engine
from gods_hands.tlock_engine import TLockError
from gods_hands.vault_logic import Vault, VaultError
from tests.test_tlock import FIXED_DEK, QUICKNET_SIGNATURE


@pytest.fixture
def vault(tmp_path, monkeypatch):
    monkeypatch.setattr(Vault, "_get_machine_id", lambda *a, **k: bytes(range(64)))
    return Vault(str(tmp_path / "vault.json"))


@pytest.mark.parametrize(
    "wrapped,legacy", [(True, True), (True, False), (False, False)]
)
def test_migrated_soft_records_can_still_reveal(vault, wrapped, legacy):
    key = vault._derive_key_simple(1.0, version=1, legacy_machine=legacy)
    item = {"name": "old", "mode": "simple", "type": "text", "unlock_timestamp": 1.0}
    if wrapped:
        item["wrapped_dek"] = Fernet(key).encrypt(FIXED_DEK).decode()
        key = base64.urlsafe_b64encode(FIXED_DEK)
    item["secret_enc"] = Fernet(key).encrypt(b"recover me").decode()
    vault._save_raw({"items": {"old": item}})
    assert vault.reveal("old")["secret"] == "recover me"


def test_legacy_key_failures_are_actionable(vault):
    with pytest.raises(VaultError, match="Legacy soft-lock key"):
        vault._simple_key({"unlock_timestamp": 1, "wrapped_dek": "bad"})
    with pytest.raises(VaultError, match="Wrapped key authentication"):
        vault._simple_key({"unlock_timestamp": 1, "wrapped_dek_simple": "bad"})
    with pytest.raises(VaultError, match="Unsupported lock mode"):
        vault._entry_key({"mode": "unknown"})


@pytest.mark.parametrize("value", [None, "not-a-uuid", "../target", "a/b", 1])
def test_payload_paths_reject_untrusted_identifiers(vault, value):
    with pytest.raises(VaultError):
        vault._enc_path(value)


def test_public_operation_input_checks(vault, tmp_path, monkeypatch):
    with pytest.raises(TypeError):
        vault.lock(123, "secret", 1)
    with pytest.raises(TypeError):
        vault.lock("note", b"secret", 1)
    with pytest.raises(ValueError):
        vault.lock("note", "secret", 1, type="invalid")
    monkeypatch.setattr(Vault, "MAX_SECRET_BYTES", 1)
    with pytest.raises(ValueError, match="maximum size"):
        vault.lock("note", "large", 1)
    with pytest.raises(FileNotFoundError):
        vault.lock_large("file", tmp_path / "absent", "absent", 1)
    source = tmp_path / "source"
    source.write_bytes(b"source")
    with pytest.raises(ValueError, match="filename"):
        vault.lock_large("file", source, "..", 1)
    with pytest.raises(VaultError, match="directory does not exist"):
        vault._stream_decrypt_file(source, tmp_path / "absent" / "out", FIXED_DEK)


def test_missing_payload_and_record_type(vault, tmp_path):
    item = {
        "name": "file",
        "mode": "simple",
        "type": "large_file",
        "enc_id": "11111111-1111-4111-8111-111111111111",
        "original_filename": "source",
        "unlock_timestamp": 1,
        "wrapped_dek_simple": "bad",
    }
    vault._save_raw({"items": {"file": item}})
    with pytest.raises(VaultError, match="large file"):
        vault.reveal("file")
    with pytest.raises(VaultError, match="missing or unsafe"):
        vault.reveal_to_file("file", tmp_path / "out")
    for field in ["wrapped_dek_simple", "original_filename"]:
        malformed = dict(item)
        del malformed[field]
        with pytest.raises(VaultError):
            vault._validate_record("file", malformed, Vault.SCHEMA)


def test_device_metadata_fallback(vault, monkeypatch):
    # v5/v6 vaults may be signed with the unfiltered (OEM placeholder) seed.
    unfiltered = b"x" * 64
    data = {"schema": Vault.SCHEMA, "items": {}}
    data["_hmac"] = vault._compute_hmac_with_key(data, vault._integrity_key(unfiltered))
    vault.file_path.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(
        vault,
        "_get_legacy_v2_machine_id",
        lambda reject_garbage=True, **_kwargs: (
            b"y" * 64 if reject_garbage else unfiltered
        ),
    )
    assert vault._load_raw()["items"] == {}
    assert vault._machine_seed == unfiltered


@pytest.mark.parametrize("value", [None, True, "1", -1, 0, 2**64])
def test_tlock_round_input_is_strict(value):
    with pytest.raises((TLockError, ValueError)):
        Engine.encrypt_dek(FIXED_DEK, value)


@pytest.mark.parametrize("dek", [None, "secret", b"short"])
def test_tlock_key_input_is_strict(dek):
    with pytest.raises((TypeError, ValueError)):
        Engine.encrypt_dek(dek, 1000)


def test_tlock_helper_and_boundary_errors(monkeypatch):
    for method in [Engine._h2, Engine._h4]:
        with pytest.raises(TLockError):
            method(None, 33)
    with pytest.raises(TLockError):
        Engine._xor(b"a", b"ab")
    with pytest.raises(TLockError):
        Engine._serialize_fq12(None)
    with pytest.raises(TLockError):
        Engine.validate_bundle([])
    with pytest.raises(TLockError):
        Engine._deserialize_signature("bad")
    monkeypatch.setattr(
        te, "pairing", lambda *a, **k: (_ for _ in ()).throw(ValueError("bad field"))
    )
    with pytest.raises(TLockError, match="Could not verify"):
        Engine.verify_round_signature(1000, QUICKNET_SIGNATURE)


def test_randomized_key_wrapping_round_trips():
    import os

    for _ in range(3):
        key = os.urandom(32)
        assert (
            Engine.decrypt_dek(Engine.encrypt_dek(key, 1000), QUICKNET_SIGNATURE) == key
        )


def test_pinned_key_corruption_fails_closed(monkeypatch):
    monkeypatch.setattr(Engine, "_pk_g2_cached", None)
    monkeypatch.setattr(te, "PUBLIC_KEY_HEX", "xx")
    with pytest.raises(TLockError, match="Pinned quicknet public key"):
        Engine._get_pk_g2()
