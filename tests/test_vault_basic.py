import hashlib
import hmac
import json

import pytest

from gods_hands import vault_logic
from gods_hands.vault_logic import Vault, VaultError, VaultLockedError

FIXED_MACHINE_SEED = bytes(range(64))
BASE_TIME = 2_000_000_000.0
SOFT_LOCK_DAYS = 4 * 60 / 86_400


def _fixed_machine_id(_self, reject_garbage=True):
    del reject_garbage
    return FIXED_MACHINE_SEED


@pytest.fixture
def temp_vault(tmp_path, monkeypatch):
    """Create a vault whose device identity and clock are test-controlled."""
    monkeypatch.setattr(Vault, "_get_machine_id", _fixed_machine_id)
    monkeypatch.setattr(vault_logic.time, "time", lambda: BASE_TIME)
    return Vault(file_path=str(tmp_path / "vault.json"))


def _read_document(vault):
    return json.loads(vault.file_path.read_text(encoding="utf-8"))


def _write_signed_document(vault, data):
    document = dict(data)
    document["_hmac"] = vault._compute_vault_hmac(data)
    vault.file_path.write_text(json.dumps(document), encoding="utf-8")


def test_existing_schema7_soft_lock_is_reveal_only(temp_vault, monkeypatch):
    import base64

    from cryptography.fernet import Fernet

    dek = bytes(range(32))
    deadline = BASE_TIME + 240
    data = {
        "schema": Vault.SCHEMA,
        "items": {
            "soft-secret": {
                "name": "soft-secret",
                "type": "text",
                "mode": "simple",
                "unlock_timestamp": deadline,
                "secret_enc": Fernet(base64.urlsafe_b64encode(dek))
                .encrypt(b"hello world")
                .decode(),
                "wrapped_dek_simple": Fernet(temp_vault._derive_key_simple(deadline))
                .encrypt(dek)
                .decode(),
            }
        },
    }
    _write_signed_document(temp_vault, data)
    with pytest.raises(VaultLockedError):
        temp_vault.reveal("soft-secret")
    monkeypatch.setattr(vault_logic.time, "time", lambda: deadline)
    assert temp_vault.reveal("soft-secret")["secret"] == "hello world"


def test_duplicate_name_is_rejected_after_normalization_and_original_survives(
    temp_vault, monkeypatch
):
    first = temp_vault.lock("  duplicate  ", "original", SOFT_LOCK_DAYS)

    with pytest.raises(ValueError, match="already exists"):
        temp_vault.lock("duplicate", "replacement", SOFT_LOCK_DAYS)

    monkeypatch.setattr(vault_logic.time, "time", lambda: first["unlock_timestamp"])
    assert temp_vault.reveal("duplicate")["secret"] == "original"
    assert list(temp_vault._load_raw()["items"]) == ["duplicate"]


@pytest.mark.parametrize(
    "name",
    [
        "",
        "   ",
        "line\nbreak",
        "tab\tinside",
        "escape\x1bsequence",
        "delete\x7fcharacter",
        "x" * (Vault.MAX_NAME_CHARS + 1),
    ],
)
def test_hostile_or_ambiguous_names_are_rejected(temp_vault, name):
    with pytest.raises(ValueError):
        temp_vault.lock(name, "secret", SOFT_LOCK_DAYS)
    assert temp_vault.get_all_locks() == []


def test_vault_hmac_detects_metadata_tampering(temp_vault):
    temp_vault.lock("tamper-test", "super secret", SOFT_LOCK_DAYS)
    document = _read_document(temp_vault)
    document["items"]["tamper-test"]["unlock_timestamp"] -= 1_000
    temp_vault.file_path.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(VaultError, match="integrity check failed"):
        temp_vault._load_raw()


def test_unsigned_nonempty_vault_fails_closed(temp_vault):
    temp_vault.file_path.write_text(
        json.dumps(
            {
                "schema": Vault.SCHEMA,
                "items": {
                    "unsigned": {
                        "name": "unsigned",
                        "mode": "simple",
                        "type": "text",
                        "unlock_timestamp": BASE_TIME + 60,
                        "secret_enc": "not-a-token",
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(VaultError, match="unsigned non-empty vault"):
        temp_vault._load_raw()


def test_authenticated_but_malformed_metadata_is_rejected(temp_vault):
    data = {
        "schema": Vault.SCHEMA,
        "items": {
            "record-key": {
                "name": "different-name",
                "mode": "simple",
                "type": "text",
                "unlock_timestamp": BASE_TIME + 60,
                "secret_enc": "not-a-token",
            }
        },
    }
    _write_signed_document(temp_vault, data)

    with pytest.raises(VaultError, match="inconsistent name metadata"):
        temp_vault._load_raw()


def test_empty_unsigned_legacy_document_remains_loadable(temp_vault):
    temp_vault.file_path.write_text(
        json.dumps({"schema": "5.0-TrueFuture", "items": {}}), encoding="utf-8"
    )

    with pytest.raises(VaultError, match="Unsupported vault schema"):
        temp_vault._load_raw()


def test_non_ascii_v5_hmac_keeps_historical_ascii_json_canonicalization(temp_vault):
    data = {
        "schema": Vault.SCHEMA,
        "items": {
            "café": {
                "name": "café",
                "secret_enc": "legacy-token",
                "unlock_timestamp": BASE_TIME + 60,
                "mode": "simple",
                "type": "text",
            }
        },
    }
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
    document = {
        **data,
        "_hmac": hmac.new(
            temp_vault._vault_integrity_key,
            canonical.encode(),
            hashlib.sha256,
        ).hexdigest(),
    }
    temp_vault.file_path.write_text(
        json.dumps(document, ensure_ascii=False), encoding="utf-8"
    )

    assert temp_vault._load_raw() == data
