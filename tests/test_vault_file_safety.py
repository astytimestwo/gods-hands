"""Source-file wiping and no-clobber recovery on filesystems without hard links."""

import errno
import os
import stat

import pytest

from gods_hands import vault_logic as vl
from gods_hands.vault_logic import Vault, VaultError

FILE_KEY = b"K" * 32


@pytest.fixture
def vault(tmp_path, monkeypatch):
    monkeypatch.setattr(Vault, "_get_machine_id", lambda *a, **k: bytes(range(64)))
    (tmp_path / "vault").mkdir()
    return Vault(str(tmp_path / "vault" / "vault.json"))


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "document.pdf"
    path.write_bytes(b"SYNTHETIC-PDF-CONTENT" * 64)
    return path


def entry_names(vault):
    return [entry["name"] for entry in vault.get_all_locks()]


def leftover_payloads(vault):
    return sorted(
        p.name for p in vault.file_path.parent.iterdir() if p.suffix in {".enc", ".tmp"}
    )


# -- recovery without hard links -------------------------------------------------


@pytest.fixture
def recoverable(vault, source, monkeypatch):
    real_urandom = os.urandom
    monkeypatch.setattr(
        vl.os, "urandom", lambda n: FILE_KEY if n == 32 else real_urandom(n)
    )
    vault.lock_large("file-entry", source, source.name, 1.0)
    monkeypatch.setattr(vault, "_entry_key", lambda _item: (FILE_KEY, None))
    return vault


def unsupported_link(_source, _destination):
    error = OSError("Incorrect function")
    error.winerror = 1  # ERROR_INVALID_FUNCTION, as reported by FAT32/exFAT
    error.errno = errno.EINVAL
    raise error


def test_recovery_falls_back_to_exclusive_copy_without_hard_links(
    recoverable, source, tmp_path, monkeypatch
):
    monkeypatch.setattr(vl.os, "link", unsupported_link)
    destination = tmp_path / "recovered.pdf"
    recoverable.reveal_to_file("file-entry", destination)
    assert destination.read_bytes() == source.read_bytes()
    assert not list(tmp_path.glob(".recovered.pdf.*.tmp"))


def test_recovery_fallback_never_overwrites(recoverable, tmp_path, monkeypatch):
    monkeypatch.setattr(vl.os, "link", unsupported_link)
    destination = tmp_path / "existing.pdf"
    destination.write_bytes(b"cannot be replaced")
    with pytest.raises(VaultError, match="Destination already exists"):
        recoverable.reveal_to_file("file-entry", destination)
    assert destination.read_bytes() == b"cannot be replaced"


# -- source wiping -----------------------------------------------------------------


def test_wipe_source_removes_original_only_after_commit(vault, source):
    vault.lock_large("doc", source, source.name, 1.0, wipe_source=True)
    assert not source.exists()
    item = vault._load_raw()["items"]["doc"]
    assert vault._enc_path(item["enc_id"]).is_file()


def test_failed_sealing_never_wipes_source(vault, source, monkeypatch):
    original = source.read_bytes()

    def deadline_passed(_round):
        raise VaultError("Sealing deadline is too close or has passed; retry the lock.")

    monkeypatch.setattr(Vault, "_check_sealing_round", staticmethod(deadline_passed))
    with pytest.raises(VaultError, match="Sealing deadline"):
        vault.lock_large("doc", source, source.name, 1.0, wipe_source=True)
    assert source.read_bytes() == original
    assert entry_names(vault) == []
    assert leftover_payloads(vault) == []


def test_wipe_refuses_hard_linked_source_before_locking(vault, source, tmp_path):
    twin = tmp_path / "backup-copy.pdf"
    try:
        os.link(source, twin)
    except OSError:
        pytest.skip("hard links are unavailable on this filesystem")
    original = source.read_bytes()
    with pytest.raises(ValueError, match="hard link"):
        vault.lock_large("doc", source, source.name, 1.0, wipe_source=True)
    assert source.read_bytes() == original
    assert twin.read_bytes() == original
    assert entry_names(vault) == []
    assert leftover_payloads(vault) == []


def test_wipe_refuses_symbolic_link_before_locking(vault, source, tmp_path):
    link = tmp_path / "shortcut.pdf"
    try:
        link.symlink_to(source)
    except OSError:
        pytest.skip("symbolic links are unavailable to this user")
    original = source.read_bytes()
    with pytest.raises(ValueError, match="symbolic link"):
        vault.lock_large("doc", link, link.name, 1.0, wipe_source=True)
    assert source.read_bytes() == original
    assert link.is_symlink()
    assert entry_names(vault) == []


def test_wipe_refuses_read_only_source_before_locking(vault, source):
    source.chmod(stat.S_IREAD)
    try:
        if os.access(source, os.W_OK):
            pytest.skip("this user can write read-only files")
        with pytest.raises(ValueError, match="read-only"):
            vault.lock_large("doc", source, source.name, 1.0, wipe_source=True)
        assert entry_names(vault) == []
        assert leftover_payloads(vault) == []
    finally:
        source.chmod(stat.S_IREAD | stat.S_IWRITE)


def test_source_changed_after_encryption_is_not_wiped(vault, source, monkeypatch):
    real_encrypt = Vault._stream_encrypt_file

    def encrypt_then_edit(self, src, destination, file_key):
        real_encrypt(self, src, destination, file_key)
        with open(src, "ab") as stream:
            stream.write(b"LATE-EDIT")

    monkeypatch.setattr(Vault, "_stream_encrypt_file", encrypt_then_edit)
    with pytest.raises(VaultError, match="lock was created.*not wiped"):
        vault.lock_large("doc", source, source.name, 1.0, wipe_source=True)
    assert source.read_bytes().endswith(b"LATE-EDIT")
    assert entry_names(vault) == ["doc"]
