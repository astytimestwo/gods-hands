"""Adversarial persistence, compatibility and recovery regressions."""

import base64
import copy
import errno
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet
from hypothesis import given, settings
from hypothesis import strategies as st

from gods_hands import vault_logic as vl
from gods_hands.drand_client import DrandClient, DrandOfflineError, DrandProtocolError
from gods_hands.vault_logic import Vault, VaultError, VaultOfflineError
from tests.test_tlock import FIXED_DEK, GOLDEN_BUNDLE, QUICKNET_SIGNATURE


@pytest.fixture
def vault(tmp_path, monkeypatch):
    monkeypatch.setattr(Vault, "_get_machine_id", lambda *a, **k: bytes(range(64)))
    return Vault(str(tmp_path / "vault.json"))


def record():
    return {
        "name": "note",
        "mode": "tlock",
        "type": "text",
        "target_round": 1000,
        "anchor_round": 900,
        "unlock_timestamp": DrandClient.round_to_time(1000),
        "wrapped_dek": copy.deepcopy(GOLDEN_BUNDLE),
        "secret_enc": Fernet(base64.urlsafe_b64encode(FIXED_DEK))
        .encrypt(b"content")
        .decode(),
    }


def write(vault, item=None):
    data = {
        "schema": Vault.SCHEMA,
        "items": {"note": record() if item is None else item},
    }
    document = {**data, "_hmac": vault._compute_vault_hmac(data)}
    vault.file_path.write_text(json.dumps(document), encoding="utf-8")
    return data


@pytest.mark.parametrize(
    "value", [None, True, "1", float("nan"), float("inf"), 0, -1, 1826]
)
def test_invalid_duration_never_writes(vault, value):
    with pytest.raises(ValueError):
        vault.lock("note", "secret", value)
    assert not vault.file_path.exists()


@pytest.mark.parametrize(
    "field,value",
    [
        ("name", "other"),
        ("mode", "nist"),
        ("type", "executable"),
        ("unlock_timestamp", None),
        ("unlock_timestamp", float("nan")),
        ("permanent", "yes"),
        ("secret_enc", None),
        ("target_round", True),
        ("target_round", -1),
        ("wrapped_dek", None),
        ("anchor_round", 1000),
        ("anchor_round", False),
        ("unlock_timestamp", 1),
        ("round_signature", "00"),
        ("round_signature", "z" * 96),
    ],
)
def test_authenticated_malformed_records_fail_closed(vault, field, value):
    item = record()
    item[field] = value
    write(vault, item)
    before = vault.file_path.read_bytes()
    with pytest.raises(VaultError):
        vault.get_all_locks()
    assert vault.file_path.read_bytes() == before


@pytest.mark.parametrize(
    "field,value",
    [
        ("target_round", 1001),
        ("chain_hash", "foreign"),
        ("u", "00"),
        ("version", "unknown"),
    ],
)
def test_bundle_metadata_mismatch(vault, field, value):
    item = record()
    item["wrapped_dek"][field] = value
    write(vault, item)
    with pytest.raises(VaultError):
        vault._load_raw()


@pytest.mark.parametrize(
    "document",
    [
        [],
        {},
        {"schema": Vault.SCHEMA, "items": []},
        {"schema": "6.0-TLock", "items": {}},
        {"schema": "5.0-TrueFuture", "items": {}},
        {"schema": Vault.SCHEMA, "items": {}, "unknown": 1},
    ],
)
def test_invalid_documents_do_not_become_empty_vaults(vault, document):
    vault.file_path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(VaultError):
        vault._load_raw()


@pytest.mark.parametrize(
    "raw", ["", "{", "null", '{"schema":"7.0-TLock","items":{},"_hmac":42}']
)
def test_truncated_or_invalid_json(vault, raw):
    vault.file_path.write_text(raw, encoding="utf-8")
    with pytest.raises(VaultError):
        vault._load_raw()


def test_size_limits_preserve_previous_document(vault, monkeypatch):
    write(vault)
    before = vault.file_path.read_bytes()
    monkeypatch.setattr(Vault, "MAX_VAULT_BYTES", 10)
    with pytest.raises(VaultError, match="size limit"):
        vault._load_raw()
    with pytest.raises(VaultError, match="size limit"):
        vault._save_raw({"items": {}})
    assert vault.file_path.read_bytes() == before


def test_permanent_flag_is_ignored_and_stripped(vault):
    item = record()
    item["permanent"] = True
    data = write(vault, item)
    vault._save_raw(data)
    assert "permanent" not in vault._load_raw()["items"]["note"]
    assert vault.delete_lock("note")


def test_reveal_errors_and_cache_failure(vault, monkeypatch, tmp_path):
    with pytest.raises(FileNotFoundError):
        vault.reveal("missing")
    with pytest.raises(FileNotFoundError):
        vault.reveal_to_file("missing", tmp_path / "out")
    write(vault)
    with pytest.raises(VaultError, match="not a large-file"):
        vault.reveal_to_file("note", tmp_path / "out")
    monkeypatch.setattr(
        vault, "_save_raw", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full"))
    )
    assert vault.reveal("note")["secret"] == "content"


@pytest.mark.parametrize(
    "failure", [DrandOfflineError("offline"), DrandProtocolError("bad response")]
)
def test_reveal_network_failure_is_explicit(vault, monkeypatch, failure):
    write(vault)
    monkeypatch.setattr(
        DrandClient, "get_round_signature", lambda *a: (_ for _ in ()).throw(failure)
    )
    with pytest.raises(VaultOfflineError):
        vault.reveal("note")


def test_invalid_cached_signature_and_ciphertext(vault):
    item = record()
    item["round_signature"] = "00" * 48
    write(vault, item)
    with pytest.raises(VaultError, match="Cached"):
        vault.reveal("note")
    item["round_signature"] = QUICKNET_SIGNATURE.hex()
    item["secret_enc"] = "bad-token"
    write(vault, item)
    with pytest.raises(VaultError, match="Secret authentication"):
        vault.reveal("note")


def test_incompatible_tlock_is_not_retried(vault):
    item = record()
    item["wrapped_dek"]["version"] = "tlock-v1"
    write(vault, item)
    with pytest.raises(VaultError, match="unrecoverable"):
        vault.reveal("note")


def test_sealing_round_and_deadline_fail_closed(vault, monkeypatch):
    monkeypatch.setattr(DrandClient, "get_latest_round", lambda: {"round": 1000})
    with pytest.raises(VaultError, match="deadline"):
        vault.lock("note", "secret", 1 / 86400)
    assert not vault.file_path.exists()
    with pytest.raises(VaultError, match="deadline"):
        vault._save_raw({"items": {}}, sealing_deadline=0)
    assert not vault.file_path.exists()
    assert not list(vault.file_path.parent.glob(".*.tmp"))


def test_network_failure_removes_staged_file(vault, monkeypatch, tmp_path):
    source = tmp_path / "source"
    source.write_bytes(b"original")
    monkeypatch.setattr(
        DrandClient,
        "get_lock_criteria",
        lambda *a: (_ for _ in ()).throw(DrandOfflineError("offline")),
    )
    with pytest.raises(VaultOfflineError):
        vault.lock("note", "secret", 1)
    with pytest.raises(VaultOfflineError):
        vault.lock_large("file", source, "source", 1)
    assert not list(tmp_path.glob(".*.tmp"))
    assert source.read_bytes() == b"original"


def test_post_commit_error_never_deletes_referenced_ciphertext(
    vault, monkeypatch, tmp_path
):
    source = tmp_path / "source"
    source.write_bytes(b"must survive")
    save = vault._save_raw

    def fail_after_commit(*args, **kwargs):
        save(*args, **kwargs)
        raise OSError("simulated durability failure after replace")

    monkeypatch.setattr(vault, "_save_raw", fail_after_commit)
    with pytest.raises(OSError):
        vault.lock_large("file", source, "source", 1)
    item = vault._load_raw()["items"]["file"]
    assert vault._enc_path(item["enc_id"]).is_file()
    monkeypatch.setattr(vault, "_save_raw", save)
    vault.reveal_to_file("file", tmp_path / "out")
    assert (tmp_path / "out").read_bytes() == b"must survive"


def test_failed_metadata_replace_preserves_old_vault(vault, monkeypatch):
    write(vault)
    before = vault.file_path.read_bytes()
    monkeypatch.setattr(
        vl.os, "replace", lambda *a: (_ for _ in ()).throw(OSError("disk error"))
    )
    with pytest.raises(OSError):
        vault._save_raw({"items": {}})
    assert vault.file_path.read_bytes() == before


def test_process_lock_times_out_without_modification(vault):
    write(vault)
    before = vault.file_path.read_bytes()
    # Child uses a real OS lock, not a mocked lock implementation.
    code = "from gods_hands.vault_logic import Vault; import sys; v=Vault(sys.argv[1]); v.LOCK_TIMEOUT_SECONDS=.1\nwith v._exclusive_lock(): pass"
    with vault._exclusive_lock():
        result = subprocess.run(
            [sys.executable, "-c", code, str(vault.file_path)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    assert result.returncode != 0
    assert "lock acquisition timed out" in result.stderr
    assert vault.file_path.read_bytes() == before


def test_lock_retry_and_timeout(vault, monkeypatch):
    calls = []

    def acquire():
        calls.append(1)
        if len(calls) == 1:
            raise OSError(errno.EAGAIN, "busy")

    monkeypatch.setattr(vl.time, "sleep", lambda *a: None)
    vault._acquire_lock(acquire)
    assert len(calls) == 2
    vault.LOCK_TIMEOUT_SECONDS = 0
    with pytest.raises(VaultError, match="timed out"):
        vault._acquire_lock(lambda: (_ for _ in ()).throw(OSError("busy")))


@pytest.mark.parametrize("header", [b"oops", b"GVL2", b"GVL2" + b"x" * 20])
def test_file_headers_fail_before_output(vault, tmp_path, header):
    source = tmp_path / "bad.enc"
    source.write_bytes(header)
    with pytest.raises(VaultError):
        vault._stream_decrypt_file(source, tmp_path / "out", FIXED_DEK)
    assert not (tmp_path / "out").exists()


def test_file_destination_race_never_clobbers(vault, tmp_path, monkeypatch):
    source, encrypted, output = (
        tmp_path / n for n in ("source", "encrypted", "output")
    )
    source.write_bytes(b"original")
    vault._stream_encrypt_file(source, encrypted, FIXED_DEK)
    link = vl.os.link

    def race(src, dst):
        output.write_bytes(b"other writer")
        link(src, dst)

    monkeypatch.setattr(vl.os, "link", race)
    with pytest.raises(VaultError, match="already exists"):
        vault._stream_decrypt_file(encrypted, output, FIXED_DEK)
    assert output.read_bytes() == b"other writer"


@pytest.mark.parametrize(
    "value,expected",
    [("", True), ("none", True), ("aaaa", True), ("serial-123", False)],
)
def test_machine_placeholder_filter(value, expected):
    assert vl._is_garbage_identifier(value) is expected


def test_machine_seed_probe_failures_are_deterministic(monkeypatch):
    monkeypatch.setattr(
        Vault, "_powershell_path", lambda self: Path("C:/Windows/PowerShell.exe")
    )
    monkeypatch.setattr(vl.uuid, "getnode", lambda: 123456)
    monkeypatch.setattr(
        vl.subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(
            returncode=0, stdout="abc|none||FFFFFFFF|uuid-xyz"
        ),
    )
    obj = Vault.__new__(Vault)
    good = obj._get_machine_id()
    assert len(good) == 64
    assert good != obj._get_machine_id(reject_garbage=False)
    monkeypatch.setattr(
        vl.subprocess,
        "run",
        lambda *a, **k: (_ for _ in ()).throw(OSError("not available")),
    )
    assert (
        Vault.__new__(Vault)._get_machine_id() == Vault.__new__(Vault)._get_machine_id()
    )
    assert len(obj._get_legacy_machine_id()) == 64


@given(st.text(max_size=150))
@settings(max_examples=100)
def test_name_validation_never_accepts_controls(value):
    try:
        name = Vault._normalize_name(value)
    except (ValueError, TypeError):
        return
    assert 0 < len(name) <= 128
    assert all(ord(c) >= 32 and ord(c) != 127 for c in name)
