"""Device-bound vault metadata: stable seeds, v0.1.0 compatibility and re-binding."""

import base64
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet

from gods_hands import cli
from gods_hands import vault_logic as vl
from gods_hands.vault_logic import Vault, VaultError

# Seeds produced by the shipped v0.1.0 implementation (commit 614d0f6) for the
# fixed inputs of the ``device`` fixture. They pin compatibility to the code that
# was released rather than to a re-implementation of it.
V010_POSIX_SEED = bytes.fromhex(
    "e1571b33e21a6029666427b23cb248178792d71f1cd0202736401ff7a571543f"
    "2248631ad3c21d8aaeb5c138ded0a70ad0da45699fc3abc52d664ff20ab203ce"
)
V010_WINDOWS_SEED = bytes.fromhex(
    "ebeee864a27040ba035391c8b802f4f58e351f08ba090614bdae4e0cfb5d1632"
    "dbc7e4e794fa1a819faf1e534dcd74643d2fedb183491ca00944980b4ef8165e"
)
V010_WINDOWS_UNFILTERED_SEED = bytes.fromhex(
    "1d46efd3b0fa844f915b0caf40d5e4b27ccac0272718ce299bd37fa34ccf5f28"
    "e273185a06a3e1f1d3ee923cb469def36a375b8a156e3a04c08c526945f74448"
)
CIM_OUTPUT = "SN-12345|4C4C4544-0042-3510-8048-B4C04F4E4E32|To be filled by O.E.M.\n"
FOREIGN_SEED = b"another computer" * 4
SOFT_UNLOCKED_AT = 1_000_000.0


@pytest.fixture
def device(monkeypatch):
    """Deterministic device inputs; the defaults model a Linux machine."""
    probes = []
    monkeypatch.setattr(vl.uuid, "getnode", lambda: 0x0123456789AB)
    monkeypatch.setattr(vl.platform, "node", lambda: "host-alpha")
    monkeypatch.setattr(vl.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(vl.platform, "processor", lambda: "test-cpu")

    def fake_run(*args, **kwargs):
        probes.append(args)
        return SimpleNamespace(returncode=0, stdout=CIM_OUTPUT)

    monkeypatch.setattr(vl.subprocess, "run", fake_run)

    def configure(*, windows=False, linux_id=None, macos_id=None):
        powershell = Path("C:/Windows/powershell.exe") if windows else None
        monkeypatch.setattr(Vault, "_powershell_path", staticmethod(lambda: powershell))
        monkeypatch.setattr(
            Vault, "_read_linux_machine_id", staticmethod(lambda: linux_id)
        )
        monkeypatch.setattr(Vault, "_read_macos_uuid", staticmethod(lambda: macos_id))

    configure(linux_id=b"0123456789abcdef0123456789abcdef")
    return SimpleNamespace(configure=configure, probes=probes)


def write_signed(path, items, seed):
    data = {"schema": Vault.SCHEMA, "items": items}
    tag = Vault._compute_hmac_with_key(data, Vault._integrity_key(seed))
    path.write_text(json.dumps(dict(data, _hmac=tag)), encoding="utf-8")


def stored_tag(path):
    return json.loads(path.read_text(encoding="utf-8"))["_hmac"]


def soft_item(vault, seed, secret=b"legacy soft secret"):
    """A schema-7 soft lock whose key was derived from ``seed``."""
    dek = bytes(range(32))
    vault._machine_seed = seed
    soft_key = vault._derive_key_simple(SOFT_UNLOCKED_AT)
    return {
        "name": "soft",
        "type": "text",
        "mode": "simple",
        "unlock_timestamp": SOFT_UNLOCKED_AT,
        "secret_enc": Fernet(base64.urlsafe_b64encode(dek)).encrypt(secret).decode(),
        "wrapped_dek_simple": Fernet(soft_key).encrypt(dek).decode(),
    }


# -- stable seed -------------------------------------------------------------


def test_stable_seed_ignores_hostname_and_network_adapter(device, monkeypatch):
    before = Vault.__new__(Vault)._get_machine_id()
    monkeypatch.setattr(vl.platform, "node", lambda: "host-bravo")
    monkeypatch.setattr(vl.uuid, "getnode", lambda: 0xAABBCCDDEEFF)
    assert Vault.__new__(Vault)._get_machine_id() == before


def test_hardware_identifiers_are_probed_once_per_vault(device, tmp_path):
    device.configure(windows=True)
    path = tmp_path / "vault.json"
    write_signed(path, {}, V010_WINDOWS_UNFILTERED_SEED)
    assert Vault(str(path)).get_all_locks() == []
    assert len(device.probes) == 1


# -- v0.1.0 compatibility -------------------------------------------------------


@pytest.mark.parametrize(
    "probes",
    [
        {"linux_id": b"0123456789abcdef"},
        {"macos_id": b"0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9"},
    ],
    ids=["linux", "macos"],
)
def test_v010_vault_opens_on_linux_and_macos(device, tmp_path, probes):
    device.configure(**probes)
    path = tmp_path / "vault.json"
    write_signed(path, {}, V010_POSIX_SEED)
    assert Vault(str(path)).get_all_locks() == []


@pytest.mark.parametrize("seed", [V010_WINDOWS_SEED, V010_WINDOWS_UNFILTERED_SEED])
def test_v010_vault_opens_on_windows(device, tmp_path, seed):
    device.configure(windows=True)
    path = tmp_path / "vault.json"
    write_signed(path, {}, seed)
    assert Vault(str(path)).get_all_locks() == []


def test_v010_vault_moves_to_stable_seed_on_next_write(device, tmp_path, monkeypatch):
    device.configure(windows=True)
    path = tmp_path / "vault.json"
    write_signed(path, {}, V010_WINDOWS_SEED)
    Vault(str(path)).lock("note", "synthetic note", 1.0)

    # v0.1.0 seeds include the hostname; the re-signed vault must not.
    monkeypatch.setattr(vl.platform, "node", lambda: "renamed-host")
    assert [entry["name"] for entry in Vault(str(path)).get_all_locks()] == ["note"]


def test_reading_a_v010_vault_does_not_rewrite_it(device, tmp_path):
    path = tmp_path / "vault.json"
    write_signed(path, {}, V010_POSIX_SEED)
    before = path.read_bytes()
    Vault(str(path)).get_all_locks()
    assert path.read_bytes() == before


def test_soft_lock_keys_survive_resigning(device, tmp_path):
    path = tmp_path / "vault.json"
    vault = Vault(str(path))
    write_signed(path, {"soft": soft_item(vault, V010_POSIX_SEED)}, V010_POSIX_SEED)

    reopened = Vault(str(path))
    assert reopened.reveal("soft")["secret"] == "legacy soft secret"
    reopened.lock("note", "synthetic note", 1.0)
    stable_key = Vault._integrity_key(Vault.__new__(Vault)._get_machine_id())
    assert stored_tag(path) == Vault._compute_hmac_with_key(
        json.loads(path.read_text(encoding="utf-8")), stable_key
    )
    assert Vault(str(path)).reveal("soft")["secret"] == "legacy soft secret"


# -- explicit re-binding ------------------------------------------------------


def test_foreign_vault_fails_closed_without_writing(device, tmp_path):
    path = tmp_path / "vault.json"
    write_signed(path, {}, FOREIGN_SEED)
    before = path.read_bytes()
    with pytest.raises(vl.VaultIntegrityError, match="different device"):
        Vault(str(path)).get_all_locks()
    assert path.read_bytes() == before


def test_rebind_device_resigns_a_moved_vault_once(device, tmp_path):
    path = tmp_path / "vault.json"
    write_signed(path, {}, FOREIGN_SEED)
    assert Vault(str(path)).rebind_device() is True
    assert Vault(str(path)).get_all_locks() == []
    assert Vault(str(path)).rebind_device() is False


def test_rebind_device_keeps_soft_locks_recoverable(device, tmp_path):
    path = tmp_path / "vault.json"
    item = soft_item(Vault(str(path)), V010_POSIX_SEED)
    write_signed(path, {"soft": item}, FOREIGN_SEED)
    assert Vault(str(path)).rebind_device() is True
    assert Vault(str(path)).reveal("soft")["secret"] == "legacy soft secret"


@pytest.mark.parametrize(
    "document",
    [
        "not json",
        json.dumps({"schema": Vault.SCHEMA, "items": {"x": {"name": "x"}}}),
        "unsupported",
    ],
    ids=["malformed", "unsigned", "unsupported-schema"],
)
def test_rebind_device_never_blesses_invalid_vaults(device, tmp_path, document):
    path = tmp_path / "vault.json"
    if document == "unsupported":
        data = {"schema": "6.0-Legacy", "items": {}}
        tag = Vault._compute_hmac_with_key(data, Vault._integrity_key(FOREIGN_SEED))
        document = json.dumps(dict(data, _hmac=tag))
    path.write_text(document, encoding="utf-8")
    with pytest.raises(VaultError) as raised:
        Vault(str(path)).rebind_device()
    assert not isinstance(raised.value, vl.VaultIntegrityError)
    assert path.read_text(encoding="utf-8") == document


def test_rebind_device_waits_for_the_vault_lock(device, tmp_path, monkeypatch):
    path = tmp_path / "vault.json"
    write_signed(path, {}, FOREIGN_SEED)
    before = path.read_bytes()
    monkeypatch.setattr(Vault, "LOCK_TIMEOUT_SECONDS", 0.2)
    holder = Vault(str(path))
    with holder._exclusive_lock(), pytest.raises(VaultError, match="busy"):
        Vault(str(path)).rebind_device()
    assert path.read_bytes() == before


# -- platform probes ------------------------------------------------------------


def test_linux_machine_id_probe(tmp_path, monkeypatch):
    machine_id = tmp_path / "machine-id"
    monkeypatch.setattr(Vault, "_LINUX_MACHINE_ID_PATHS", (machine_id,))
    monkeypatch.setattr(vl.sys, "platform", "linux")
    assert Vault._read_linux_machine_id() is None
    machine_id.write_text("uninitialized\n", encoding="utf-8")
    assert Vault._read_linux_machine_id() is None
    machine_id.write_text("4c2f5e1d9b0a\n", encoding="utf-8")
    assert Vault._read_linux_machine_id() == b"4c2f5e1d9b0a"
    monkeypatch.setattr(vl.sys, "platform", "win32")
    assert Vault._read_linux_machine_id() is None


def test_macos_probe_uses_pinned_ioreg(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        return SimpleNamespace(
            returncode=0,
            stdout='  "IOPlatformUUID" = "0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9"\n',
        )

    monkeypatch.setattr(vl.sys, "platform", "darwin")
    monkeypatch.setattr(vl.subprocess, "run", fake_run)
    assert Vault._read_macos_uuid() == b"0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9"
    assert calls[0][0] == "/usr/sbin/ioreg"


# -- command line ---------------------------------------------------------------


def test_cli_integrity_error_suggests_device_migration(device, tmp_path, capsys):
    path = tmp_path / "vault.json"
    write_signed(path, {}, FOREIGN_SEED)
    assert cli.main(["--vault", str(path), "list"]) == 1
    assert "--allow-device-migration" in capsys.readouterr().err


def test_cli_device_migration_rebinds_then_runs_command(device, tmp_path, capsys):
    path = tmp_path / "vault.json"
    write_signed(path, {}, FOREIGN_SEED)
    assert cli.main(["--vault", str(path), "--allow-device-migration", "list"]) == 0
    assert "NOTICE" in capsys.readouterr().err
    assert cli.main(["--vault", str(path), "list"]) == 0
    assert "NOTICE" not in capsys.readouterr().err
