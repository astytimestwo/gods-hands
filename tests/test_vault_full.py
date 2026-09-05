import pytest

from gods_hands import vault_logic
from gods_hands.drand_client import DrandClient
from gods_hands.tlock_engine import TLockEngine
from gods_hands.vault_logic import Vault, VaultError, VaultLockedError

FIXED_MACHINE_SEED = bytes(range(64))
BASE_TIME = 2_000_000_000.0
SOFT_LOCK_DAYS = 4 * 60 / 86_400
STRONG_LOCK_DAYS = 5 * 60 / 86_400

# Authentic production Quicknet beacon for round 1000.
# https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/1000
QUICKNET_ROUND_1000_SIGNATURE = bytes.fromhex(
    "b44679b9a59af2ec876b1a6b1ad52ea9b1615fc3982b19576350f93447cb1125"
    "e342b73a8dd2bacbe47e4b6b63ed5e39"
)


def _fixed_machine_id(_self, reject_garbage=True):
    del reject_garbage
    return FIXED_MACHINE_SEED


def _unexpected_network(*_args, **_kwargs):
    raise AssertionError("tests must not contact a live drand relay")


@pytest.fixture
def temp_vault(tmp_path, monkeypatch):
    monkeypatch.setattr(Vault, "_get_machine_id", _fixed_machine_id)
    monkeypatch.setattr(vault_logic.time, "time", lambda: BASE_TIME)
    return Vault(file_path=str(tmp_path / "vault.json"))


def test_strong_lock_round_1000_encrypts_and_reveals_with_authentic_signature(
    temp_vault, monkeypatch
):
    criteria_calls = []

    def round_1000_criteria(_cls, duration_seconds):
        criteria_calls.append(duration_seconds)
        return {
            "lock_timestamp": DrandClient.round_to_time(900),
            "requested_unlock_timestamp": DrandClient.round_to_time(900)
            + duration_seconds,
            "unlock_timestamp": DrandClient.round_to_time(1000),
            "target_round": 1000,
            "chain_hash": DrandClient.CHAIN_HASH,
            "anchor_round": 900,
        }

    monkeypatch.setattr(
        DrandClient, "get_lock_criteria", classmethod(round_1000_criteria)
    )
    metadata = temp_vault.lock("strong-secret", "future plaintext", STRONG_LOCK_DAYS)

    assert criteria_calls == [pytest.approx(300)]
    assert metadata["mode"] == "tlock"
    assert metadata["target_round"] == 1000
    item = temp_vault._load_raw()["items"]["strong-secret"]
    assert item["wrapped_dek"]["version"] == TLockEngine.FORMAT_VERSION
    assert item["wrapped_dek"]["target_round"] == 1000
    assert "round_signature" not in item

    monkeypatch.setattr(
        DrandClient,
        "get_round_signature",
        classmethod(lambda _cls, round_number: None),
    )
    with pytest.raises(VaultLockedError) as caught:
        temp_vault.reveal("strong-secret")
    assert caught.value.target_round == 1000

    fetched_rounds = []

    def authentic_signature(_cls, round_number):
        fetched_rounds.append(round_number)
        return QUICKNET_ROUND_1000_SIGNATURE

    monkeypatch.setattr(
        DrandClient, "get_round_signature", classmethod(authentic_signature)
    )
    assert temp_vault.reveal("strong-secret")["secret"] == "future plaintext"
    assert fetched_rounds == [1000]

    cached = temp_vault._load_raw()["items"]["strong-secret"]["round_signature"]
    assert cached == QUICKNET_ROUND_1000_SIGNATURE.hex()

    def network_must_not_be_used(_cls, _round_number):
        raise AssertionError("a cached verified signature should make reveal offline")

    monkeypatch.setattr(
        DrandClient, "get_round_signature", classmethod(network_must_not_be_used)
    )
    assert temp_vault.reveal("strong-secret")["secret"] == "future plaintext"


def test_large_file_authentication_no_clobber_and_temp_cleanup(
    temp_vault, tmp_path, monkeypatch
):
    source = tmp_path / "source.bin"
    plaintext = bytes(range(256)) * 32
    source.write_bytes(plaintext)
    metadata = temp_vault.lock_large(
        "locked-file", source, "source.bin", SOFT_LOCK_DAYS
    )
    item = temp_vault._load_raw()["items"]["locked-file"]
    encrypted_path = temp_vault._enc_path(item["enc_id"])
    pristine_encrypted = encrypted_path.read_bytes()
    assert pristine_encrypted.startswith(Vault.ENC_MAGIC)

    monkeypatch.setattr(vault_logic.time, "time", lambda: metadata["unlock_timestamp"])

    existing = tmp_path / "existing.bin"
    existing.write_bytes(b"must survive")
    with pytest.raises(VaultError, match="Destination already exists"):
        temp_vault.reveal_to_file("locked-file", existing)
    assert existing.read_bytes() == b"must survive"

    output = tmp_path / "revealed.bin"
    temp_vault.reveal_to_file("locked-file", output)
    assert output.read_bytes() == plaintext
    output.unlink()

    tampered = bytearray(pristine_encrypted)
    tampered[-1] ^= 0x01
    encrypted_path.write_bytes(tampered)
    with pytest.raises(VaultError, match="HMAC verification failed"):
        temp_vault.reveal_to_file("locked-file", output)
    assert not output.exists()
    assert list(tmp_path.glob(f".{output.name}.*.tmp")) == []

    encrypted_path.write_bytes(pristine_encrypted)

    def fail_link(_source, _destination):
        raise OSError("simulated no-clobber commit failure")

    monkeypatch.setattr(vault_logic.os, "link", fail_link)
    with pytest.raises(VaultError, match="Could not atomically create"):
        temp_vault.reveal_to_file("locked-file", output)
    assert not output.exists()
    assert list(tmp_path.glob(f".{output.name}.*.tmp")) == []


def test_duplicate_large_file_lock_cleans_staged_payload(temp_vault, tmp_path):
    temp_vault.lock("taken", "original", SOFT_LOCK_DAYS)
    source = tmp_path / "source.txt"
    source.write_text("payload", encoding="utf-8")
    before_payloads = set(tmp_path.glob("*.enc"))
    before_temps = set(tmp_path.glob(".*.tmp"))

    with pytest.raises(ValueError, match="already exists"):
        temp_vault.lock_large("taken", source, source.name, SOFT_LOCK_DAYS)

    assert set(tmp_path.glob("*.enc")) == before_payloads
    assert set(tmp_path.glob(".*.tmp")) == before_temps
    assert temp_vault._load_raw()["items"]["taken"]["type"] == "text"


def test_delete_removes_ciphertext_and_preserves_original(
    temp_vault, tmp_path, monkeypatch
):
    source = tmp_path / "protected.txt"
    source.write_text("protected payload", encoding="utf-8")
    metadata = temp_vault.lock_large(
        "protected-file", source, source.name, SOFT_LOCK_DAYS
    )
    record = temp_vault._load_raw()["items"]["protected-file"]
    encrypted_path = temp_vault._enc_path(record["enc_id"])

    monkeypatch.setattr(vault_logic.time, "time", lambda: metadata["unlock_timestamp"])
    assert temp_vault.delete_lock("protected-file") is True
    assert not encrypted_path.exists()
    assert temp_vault.delete_lock("protected-file") is False


def test_reset_cleans_referenced_payloads(temp_vault, tmp_path):
    source = tmp_path / "protected.bin"
    source.write_bytes(b"protected")
    temp_vault.lock("protected-text", "secret", SOFT_LOCK_DAYS)
    temp_vault.lock_large("protected-file", source, source.name, SOFT_LOCK_DAYS)
    record = temp_vault._load_raw()["items"]["protected-file"]
    encrypted_path = temp_vault._enc_path(record["enc_id"])

    temp_vault.reset()
    assert temp_vault._load_raw() == {"schema": Vault.SCHEMA, "items": {}}
    assert not encrypted_path.exists()
