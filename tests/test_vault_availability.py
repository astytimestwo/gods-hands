"""Vaults must keep opening, stay fast, and leave nothing behind when interrupted."""

import errno
import json
import os
import stat
from pathlib import Path

import pytest

from gods_hands import vault_logic as vl
from gods_hands.tlock_engine import TLockEngine
from gods_hands.vault_logic import Vault, VaultError

from .test_vault_device_binding import (  # noqa: F401 - ``device`` is a fixture
    FOREIGN_SEED,
    device,
    soft_item,
    stored_tag,
    write_signed,
)

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")


@pytest.fixture
def vault(tmp_path, monkeypatch):
    monkeypatch.setattr(Vault, "_get_machine_id", lambda *a, **k: bytes(range(64)))
    return Vault(str(tmp_path / "vault" / "vault.json"))


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "document.pdf"
    path.write_bytes(b"SYNTHETIC-PDF-CONTENT" * 64)
    return path


def leftovers(vault):
    folder = vault.file_path.parent
    if not folder.exists():
        return []
    return sorted(p.name for p in folder.iterdir() if p.suffix in {".enc", ".tmp"})


# -- a changed processor name --------------------------------------------------


@pytest.mark.parametrize("now", ["", "x86_64", "a newer cpu"])
def test_stable_seed_ignores_the_processor_name(device, monkeypatch, now):  # noqa: F811
    before = Vault.__new__(Vault)._get_machine_id()
    monkeypatch.setattr(vl.platform, "processor", lambda: now)
    assert Vault.__new__(Vault)._get_machine_id() == before


@pytest.mark.parametrize("formula", ["_get_machine_id", "_get_legacy_v2_machine_id"])
@pytest.mark.parametrize(
    "signed_with,opened_with", [("x86_64", ""), ("", "x86_64"), ("cpu", "cpu")]
)
def test_older_vaults_open_after_the_processor_name_changes(
    device,  # noqa: F811
    tmp_path,
    monkeypatch,
    formula,
    signed_with,
    opened_with,
):
    path = tmp_path / "vault.json"
    monkeypatch.setattr(vl.platform, "processor", lambda: signed_with)
    # ``processor=None`` is how 2.0.0 and v0.1.0 derived their seeds.
    seed = getattr(Vault.__new__(Vault), formula)(processor=None)
    write_signed(path, {"soft": soft_item(Vault(str(path)), seed)}, seed)

    monkeypatch.setattr(vl.platform, "processor", lambda: opened_with)
    assert Vault(str(path)).reveal("soft")["secret"] == "legacy soft secret"
    Vault(str(path)).lock("note", "synthetic note", 1.0)
    stable = Vault._integrity_key(Vault.__new__(Vault)._get_machine_id())
    document = json.loads(path.read_text(encoding="utf-8"))
    assert stored_tag(path) == Vault._compute_hmac_with_key(document, stable)
    assert Vault(str(path)).reveal("soft")["secret"] == "legacy soft secret"


# -- cost of loading ------------------------------------------------------------


def test_loading_and_saving_do_no_curve_arithmetic(vault, monkeypatch):
    for index in range(3):
        vault.lock(f"note {index}", "synthetic", 1.0)
    monkeypatch.setattr(
        TLockEngine,
        "_deserialize_g2",
        lambda *a: pytest.fail("a vault load must stay cheap"),
    )
    data = vault._load_raw()
    assert len(vault.inspect_items()) == len(vault.get_all_locks()) == 3
    vault._save_raw(data)


def test_a_bad_point_still_fails_at_reveal_and_rebind(vault):
    vault.lock("note", "synthetic", 1.0)
    data = vault._load_raw()
    data["items"]["note"]["wrapped_dek"]["u"] = "ff" * 96
    vault._save_raw(data)
    with pytest.raises(VaultError, match="canonical compressed G2"):
        vault.reveal("note")
    write_signed(vault.file_path, data["items"], FOREIGN_SEED)
    before = vault.file_path.read_bytes()
    with pytest.raises(VaultError, match="malformed"):
        vault.rebind_device()
    assert vault.file_path.read_bytes() == before


def test_a_duplicate_name_is_refused_before_encrypting(vault, source, monkeypatch):
    vault.lock("taken", "synthetic", 1.0)
    monkeypatch.setattr(
        Vault, "_stream_encrypt_file", lambda *a: pytest.fail("encrypted needlessly")
    )
    with pytest.raises(ValueError, match="already exists"):
        vault.lock_large("taken", source, source.name, 1.0)


# -- interrupted and failed locks -------------------------------------------------


def test_ctrl_c_while_encrypting_leaves_nothing(vault, source, monkeypatch):
    def interrupt(_descriptor):
        raise KeyboardInterrupt

    monkeypatch.setattr(vl.os, "fsync", interrupt)
    with pytest.raises(KeyboardInterrupt):
        vault.lock_large("doc", source, source.name, 1.0)
    assert leftovers(vault) == []


@pytest.mark.parametrize("failure", [OSError("disk full"), KeyboardInterrupt()])
def test_failure_before_the_commit_removes_the_payload(
    vault, source, monkeypatch, failure
):
    vault.lock("kept", "synthetic", 1.0)
    real_replace = os.replace

    def replace(old, new):
        if Path(new) == vault.file_path:
            raise failure
        real_replace(old, new)

    monkeypatch.setattr(vl.os, "replace", replace)
    with pytest.raises(type(failure)):
        vault.lock_large("doc", source, source.name, 1.0)
    assert leftovers(vault) == []
    assert [entry["name"] for entry in vault.get_all_locks()] == ["kept"]


def test_ctrl_c_after_the_commit_keeps_the_payload(vault, source, monkeypatch):
    real_replace = os.replace

    def replace(old, new):
        real_replace(old, new)
        if Path(new) == vault.file_path:
            raise KeyboardInterrupt

    monkeypatch.setattr(vl.os, "replace", replace)
    with pytest.raises(KeyboardInterrupt):
        vault.lock_large("doc", source, source.name, 1.0)
    enc_id = vault._load_raw()["items"]["doc"]["enc_id"]
    assert leftovers(vault) == [f"{enc_id}.enc"]


def test_an_unreadable_vault_counts_as_referencing_a_payload(vault, monkeypatch):
    assert vault._may_reference("any") is False
    monkeypatch.setattr(
        Path, "read_bytes", lambda self: (_ for _ in ()).throw(PermissionError())
    )
    assert vault._may_reference("any") is True


@posix_only
def test_unsupported_directory_sync_is_not_a_failed_save(vault, monkeypatch):
    real_fsync = os.fsync

    def fsync(descriptor):
        if stat.S_ISDIR(os.fstat(descriptor).st_mode):
            raise OSError(errno.EINVAL, "Invalid argument")
        real_fsync(descriptor)

    monkeypatch.setattr(vl.os, "fsync", fsync)
    vault.lock("note", "synthetic", 1.0)
    assert vault.delete_lock("note") is True


def test_windows_sharing_violation_is_retried(monkeypatch, tmp_path):
    attempts = []

    def replace(old, new):
        attempts.append(new)
        if len(attempts) < 3:
            raise PermissionError("in use by another process")

    monkeypatch.setattr(vl.os, "replace", replace)
    monkeypatch.setattr(vl.time, "sleep", lambda _seconds: None)
    with monkeypatch.context() as patch:
        patch.setattr(vl.os, "name", "nt")
        Vault._replace_file("old", "new")
        assert len(attempts) == 3
        attempts.clear()
        patch.setattr(vl.os, "name", "posix")
        with pytest.raises(PermissionError):
            Vault._replace_file("old", "new")


# -- names and recovery -------------------------------------------------------------


@posix_only
def test_a_name_at_the_filesystem_limit_round_trips(vault, tmp_path):
    source = tmp_path / ("n" * 251 + ".txt")
    source.write_bytes(b"long name")
    vault.lock_large("doc", source, source.name, 1.0)
    (tmp_path / "out").mkdir()
    destination = tmp_path / "out" / source.name
    vault.reveal_to_file("doc", destination)
    assert destination.read_bytes() == b"long name"


def test_undecodable_names_are_refused_before_encrypting(vault, source, monkeypatch):
    monkeypatch.setattr(
        Vault, "_stream_encrypt_file", lambda *a: pytest.fail("encrypted needlessly")
    )
    with pytest.raises(ValueError, match="not valid text"):
        vault.lock_large("doc", source, "caf\udce9.txt", 1.0)
    with pytest.raises(ValueError, match="not valid text"):
        vault.lock("caf\udce9", "synthetic", 1.0)


def test_locking_a_folder_says_so(vault, tmp_path):
    with pytest.raises(ValueError, match="is a folder"):
        vault.lock_large("doc", tmp_path, "folder", 1.0)


@pytest.fixture
def without_links(monkeypatch):
    def link(_source, _destination):
        raise OSError(errno.ENOSYS, "Function not implemented")

    monkeypatch.setattr(vl.os, "link", link)


def test_recovery_without_links_is_private(vault, source, tmp_path, without_links):
    vault.lock_large("doc", source, source.name, 1.0)
    destination = tmp_path / "recovered.pdf"
    vault.reveal_to_file("doc", destination)
    assert destination.read_bytes() == source.read_bytes()
    if os.name != "nt":
        assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    assert list(tmp_path.glob(".godshands-*")) == []


@pytest.mark.parametrize("failure", [OSError("disk full"), KeyboardInterrupt()])
def test_interrupted_copy_leaves_no_partial_output(
    vault, source, tmp_path, monkeypatch, failure
):
    destination = tmp_path / "recovered.pdf"

    def fsync(_descriptor):
        raise failure

    monkeypatch.setattr(vl.os, "fsync", fsync)
    expected = VaultError if isinstance(failure, OSError) else KeyboardInterrupt
    with pytest.raises(expected):
        vault._copy_exclusively(source, destination)
    assert not destination.exists()
    destination.write_bytes(b"someone else's file")
    with pytest.raises(VaultError, match="already exists"):
        vault._copy_exclusively(source, destination)
    assert destination.read_bytes() == b"someone else's file"


# -- where the vault lives -------------------------------------------------------------


@pytest.mark.parametrize("value", ["", "relative/folder"])
def test_unusable_data_folder_variables_are_ignored(monkeypatch, value):
    variable = "LOCALAPPDATA" if vl.sys.platform == "win32" else "XDG_DATA_HOME"
    monkeypatch.delenv(variable, raising=False)
    expected = vl._default_data_dir()
    assert expected.is_absolute()
    monkeypatch.setenv(variable, value)
    assert vl._default_data_dir() == expected


@pytest.mark.parametrize("path", ["", "  "])
def test_an_empty_path_never_means_the_default_vault(path):
    with pytest.raises(ValueError, match="empty"):
        Vault(path)


def test_a_linked_default_vault_stays_linked(tmp_path, monkeypatch, vault):
    vault.lock("one", "synthetic", 1.0)
    link = tmp_path / "default" / "vault.json"
    link.parent.mkdir()
    try:
        link.symlink_to(vault.file_path)
    except OSError:
        pytest.skip("symbolic links are unavailable to this user")
    monkeypatch.setattr(Vault, "DEFAULT_PATH", link)
    Vault().lock("two", "synthetic", 1.0)
    assert link.is_symlink()
    assert [entry["name"] for entry in vault.get_all_locks()] == ["one", "two"]


@posix_only
def test_a_new_vault_folder_is_private(vault):
    vault.lock("note", "synthetic", 1.0)
    assert stat.S_IMODE(vault.file_path.parent.stat().st_mode) == 0o700


def test_deleting_from_a_missing_vault_creates_nothing(vault):
    assert vault.delete_lock("note") is False
    assert not vault.file_path.parent.exists()
