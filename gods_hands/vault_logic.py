"""Core persistence and encryption engine for the God's Hands local vault."""

from __future__ import annotations

import base64
import errno
import hashlib
import hmac as _hmac
import json
import math
import os
import platform
import subprocess  # absolute pinned path; no shell lookup  # nosec B404
import sys
import tempfile
import time
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any, ClassVar

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .drand_client import DrandClient, DrandError, DrandOfflineError
from .drand_constants import CHAIN_HASH
from .tlock_engine import TLockEngine, TLockError

_LINK_FALLBACK_ERRNOS: set[int] = {
    code
    for code in (
        getattr(errno, "EXDEV", None),
        getattr(errno, "EPERM", None),
        getattr(errno, "ENOTSUP", None),
        getattr(errno, "EOPNOTSUPP", None),
        getattr(errno, "EINVAL", None),
        getattr(errno, "ENOSYS", None),  # some FUSE mounts
    )
    if isinstance(code, int)
}

# A directory fsync that the filesystem does not implement. The rename itself
# has already happened, so this must not be reported as a failed change.
_DIRECTORY_SYNC_UNSUPPORTED: set[int] = {
    errno.EINVAL,
    errno.ENOSYS,
    errno.ENOTSUP,
    errno.EOPNOTSUPP,
}

_LINK_FALLBACK_WINERRORS: set[int] = {
    1,  # ERROR_INVALID_FUNCTION (FAT32/exFAT hard links unsupported)
    17,  # ERROR_NOT_SAME_DEVICE
    50,  # ERROR_NOT_SUPPORTED
}


class VaultError(Exception):
    """The vault is malformed, unavailable, or failed a cryptographic check."""


class VaultLockedError(VaultError):
    def __init__(
        self,
        message: str,
        seconds_remaining: float,
        target_round: int | None = None,
    ):
        super().__init__(message)
        self.seconds_remaining = max(0.0, float(seconds_remaining))
        self.target_round = target_round


class VaultOfflineError(VaultError):
    """A network-backed operation cannot proceed without a verified beacon."""


class VaultBusyError(VaultError):
    """Another process holds the vault; nothing was read or changed."""


class VaultDeadlineError(VaultError):
    """Sealing took too long to be safe, so nothing was saved."""


class VaultOutputError(VaultError):
    """The recovered file could not be placed there; the vault itself is fine."""


class VaultIntegrityError(VaultError):
    """The metadata tag does not verify with any device seed of this computer."""


def _is_garbage_identifier(value: str) -> bool:
    """Return whether a firmware identifier is blank or a common OEM placeholder."""
    normalized = value.strip().lower()
    if not normalized:
        return True
    garbage_keywords = {
        "ffffffff",
        "0000000000",
        "none",
        "default string",
        "to be filled by o.e.m.",
        "to be filled by oem",
        "not specified",
        "unknown",
        "system serial number",
        "1234567890",
        "fill in at oem",
        "to be filled by o.e.m",
        "not applicable",
        "n/a",
        "invalid",
        "null",
        "00000000-0000-0000-0000-000000000000",
    }
    if normalized in garbage_keywords:
        return True
    return len(normalized) > 1 and all(
        character == normalized[0] for character in normalized
    )


def _is_valid_uuid(value: str) -> bool:
    """Return whether ``value`` is a canonical lowercase/uppercase UUID string."""
    try:
        parsed = uuid.UUID(str(value))
        return str(parsed) == str(value).lower()
    except (ValueError, AttributeError, TypeError):
        return False


def _default_data_dir() -> Path:
    """Return the normal per-user application data directory."""
    if sys.platform == "win32":
        variable, fallback = "LOCALAPPDATA", Path.home() / "AppData" / "Local"
    else:
        variable, fallback = "XDG_DATA_HOME", Path.home() / ".local" / "share"
    # The XDG specification says to ignore empty and relative values. Honouring
    # them would put the vault in whichever folder the command was started from.
    configured = Path(os.environ.get(variable) or fallback)
    return (configured if configured.is_absolute() else fallback) / "GodsHands"


class Vault:
    """Versioned local vault with soft and drand-backed lock modes."""

    DEFAULT_PATH = _default_data_dir() / "vault.json"
    SCHEMA = "7.0-TLock"
    SUPPORTED_SCHEMAS: ClassVar[frozenset[str]] = frozenset({SCHEMA})

    MAX_DAYS = 5 * 365
    MAX_SECRET_BYTES = 50 * 1024 * 1024
    MAX_VAULT_BYTES = 128 * 1024 * 1024
    MAX_NAME_CHARS = 128
    CHUNK_SIZE = 8 * 1024 * 1024
    LOCK_TIMEOUT_SECONDS = 10.0

    ENC_MAGIC_V1 = b"GVLT"
    ENC_MAGIC = b"GVL2"
    ENC_HEADER_SIZE = 4 + 16 + 32

    _LINUX_MACHINE_ID_PATHS: ClassVar[tuple[Path, ...]] = (
        Path("/etc/machine-id"),
        Path("/var/lib/dbus/machine-id"),
    )

    def __init__(self, file_path: str | None = None):
        if file_path is None:
            default = self.DEFAULT_PATH
            # Saving replaces the file, which would silently detach a linked vault.
            self.file_path = default.resolve() if default.is_symlink() else default
        elif not str(file_path).strip():
            # An unset shell variable must never fall through to the real vault.
            raise ValueError("Vault path is empty.")
        else:
            self.file_path = Path(file_path).expanduser().resolve()
        # Writes always sign with the stable seed. ``_machine_seed`` becomes the
        # seed that authenticated the vault, preferred for legacy soft-lock keys.
        self._machine_seed = self._get_machine_id()
        self._vault_integrity_key = self._integrity_key(self._machine_seed)

    # -- identity and local device affinity ---------------------------------

    @staticmethod
    def _integrity_key(machine_seed: bytes) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"GodsHands-vault-integrity-v1",
            info=b"vault-integrity",
        ).derive(machine_seed)

    @staticmethod
    def _powershell_path() -> Path | None:
        if sys.platform != "win32":
            return None
        system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        candidate = (
            system_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        )
        return candidate if candidate.is_file() else None

    @classmethod
    def _read_linux_machine_id(cls) -> bytes | None:
        """The systemd/D-Bus machine identifier, read only on Linux."""
        if not sys.platform.startswith("linux"):
            return None
        for candidate in cls._LINUX_MACHINE_ID_PATHS:
            try:
                content = candidate.read_text(encoding="utf-8").strip()
            except (OSError, ValueError):
                continue
            # Images that have not booted yet carry a placeholder, not an identity.
            if content and content.lower() != "uninitialized":
                return content.encode("utf-8")
        return None

    @staticmethod
    def _read_macos_uuid() -> bytes | None:
        """The hardware platform UUID, read only on macOS."""
        if sys.platform != "darwin":
            return None
        try:
            # Absolute pinned path, like PowerShell above: no PATH lookup.
            result = subprocess.run(  # nosec B603
                ["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    if "IOPlatformUUID" in line and "=" in line:
                        uuid_part = line.split("=")[-1].strip().strip('"')
                        if uuid_part and not _is_garbage_identifier(uuid_part):
                            return uuid_part.encode("utf-8")
        except (OSError, subprocess.SubprocessError):
            pass
        return None

    def _windows_hardware_identifiers(self) -> tuple[str, ...]:
        """Raw firmware identifiers from CIM, probed at most once per vault object."""
        cached: tuple[str, ...] | None = getattr(self, "_cim_identifiers", None)
        if cached is not None:
            return cached
        identifiers: tuple[str, ...] = ()
        powershell = self._powershell_path()
        if powershell is not None:
            command = (
                "Get-CimInstance Win32_ComputerSystemProduct | "
                "ForEach-Object { $_.IdentifyingNumber + '|' + $_.UUID + '|' + "
                "(Get-CimInstance Win32_BaseBoard).SerialNumber }"
            )
            try:
                result = subprocess.run(  # fixed executable and command  # nosec B603
                    [
                        str(powershell),
                        "-NoLogo",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        command,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if result.returncode == 0:
                    identifiers = tuple(result.stdout.strip().split("|"))
            except (OSError, subprocess.SubprocessError):
                pass
        self._cim_identifiers = identifiers
        return identifiers

    @staticmethod
    def _usable_identifiers(raw: tuple[str, ...], reject_garbage: bool) -> list[bytes]:
        usable: list[bytes] = []
        for part in raw:
            identifier = part.strip()
            if not identifier:
                continue
            if reject_garbage and _is_garbage_identifier(identifier):
                continue
            if not reject_garbage and identifier == "FFFFFFFF":
                continue
            usable.append(identifier.encode("utf-8"))
        return usable

    @staticmethod
    def _derive_device_seed(material: bytes) -> bytes:
        return HKDF(
            algorithm=hashes.SHA3_512(),
            length=64,
            salt=b"GodsHands-machine-salt-v2",
            info=b"GodsHands-v1-machine-seed",
        ).derive(material)

    @staticmethod
    def _system_info(processor: str | None) -> bytes:
        name = platform.processor() if processor is None else processor
        return f"{platform.machine()}-{name}".encode()

    def _get_machine_id(
        self, reject_garbage: bool = True, processor: str | None = ""
    ) -> bytes:
        """Stable device seed from firmware and OS identifiers.

        Hostnames and network adapters are excluded because they change on
        ordinary machines; the adapter address is used only when the device
        exposes no other identifier. The processor name is left empty: on Linux
        it is whatever ``uname -p`` prints, which changes with a system update.
        2.0.0 mixed it in, so older seeds are still derived with it when opening.
        """
        identifiers = self._usable_identifiers(
            self._windows_hardware_identifiers(), reject_garbage
        )
        for probe in (self._read_linux_machine_id, self._read_macos_uuid):
            identifier = probe()
            if identifier is not None:
                identifiers.append(identifier)
        if not identifiers:
            identifiers.append(uuid.getnode().to_bytes(6, "big"))
        return self._derive_device_seed(
            b"|".join(identifiers) + self._system_info(processor)
        )

    def _get_legacy_v2_machine_id(
        self, reject_garbage: bool = True, processor: str | None = None
    ) -> bytes:
        """The exact v0.1.0 seed: firmware IDs, adapter address and hostname.

        It only authenticates vaults written by v0.1.0 and earlier and recovers
        their soft-lock keys; new writes never use it.
        """
        identifiers = self._usable_identifiers(
            self._windows_hardware_identifiers(), reject_garbage
        )
        identifiers.append(uuid.getnode().to_bytes(6, "big"))
        hostname = platform.node().encode("utf-8")
        return self._derive_device_seed(
            b"|".join(identifiers) + hostname + self._system_info(processor)
        )

    def _previous_seeds(self) -> Iterator[bytes]:
        """Seeds that earlier releases may have used here, likeliest first.

        Each is tried with every processor name this computer may have reported
        at the time: the current one, none, and the plain machine architecture.
        """
        processors = (None, "", platform.machine())
        for processor in processors:
            yield self._get_machine_id(processor=processor)
        for processor in processors:
            for reject_garbage in (True, False):
                yield self._get_legacy_v2_machine_id(
                    reject_garbage=reject_garbage, processor=processor
                )

    @staticmethod
    def _get_legacy_machine_id() -> bytes:
        """Pre-v5 device seed retained only for reveal compatibility."""
        mac = uuid.getnode()
        system_info = f"{platform.machine()}-{platform.processor()}"
        seed_value = (mac << 5) ^ (len(system_info) * 997) ^ (mac >> 3)
        mixed = f"{seed_value:x}" + system_info[::-1] + f"{mac:x}"
        return hashlib.sha3_512(mixed.encode()).digest()

    # -- validation ---------------------------------------------------------

    @classmethod
    def _normalize_name(cls, value: Any) -> str:
        if not isinstance(value, str):
            raise TypeError("Name must be text.")
        name = value.strip()
        if not name:
            raise ValueError("Name is required.")
        if len(name) > cls.MAX_NAME_CHARS:
            raise ValueError(f"Name cannot exceed {cls.MAX_NAME_CHARS} characters.")
        if any(ord(character) < 32 or ord(character) == 127 for character in name):
            raise ValueError("Name cannot contain control characters.")
        cls._require_storable(name, "Name")
        return name

    @staticmethod
    def _require_storable(text: str, label: str) -> None:
        """Reject undecodable bytes (surrogates), which JSON storage cannot hold."""
        try:
            text.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(
                f"{label} contains bytes that are not valid text; rename it first."
            ) from exc

    @staticmethod
    def _lock_seconds(days: float, unlock_at: float | None) -> float:
        """Measure an exact time from now, after any slow encryption.

        A time that passed meanwhile still gives a real, one-second lock.
        """
        if unlock_at is None:
            return days * 86_400
        return max(1.0, unlock_at - time.time())

    @classmethod
    def _validate_duration(cls, days: Any) -> float:
        if (
            isinstance(days, bool)
            or not isinstance(days, (int, float))
            or not math.isfinite(days)
        ):
            raise ValueError("Duration must be a finite number.")
        days = float(days)
        if days <= 0:
            raise ValueError("Duration must be positive.")
        if days > cls.MAX_DAYS:
            raise ValueError(f"Duration exceeds maximum ({cls.MAX_DAYS} days).")
        return days

    def _enc_path(self, enc_id: Any) -> Path:
        """Resolve a UUID payload path and prove it is a direct vault-dir child."""
        if not _is_valid_uuid(enc_id):
            raise VaultError(f"Invalid encrypted file identifier: {enc_id!r}.")
        parent = self.file_path.parent.resolve()
        candidate = parent / f"{enc_id}.enc"
        if candidate.is_symlink():
            raise VaultError("Encrypted payload must not be a symbolic link.")
        resolved = candidate.resolve()
        if resolved.parent != parent:
            raise VaultError("Encrypted payload path escaped the vault directory.")
        return resolved

    @staticmethod
    def _finite_timestamp(value: Any, field: str) -> float:
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
        ):
            raise VaultError(f"Record field {field!r} must be a finite timestamp.")
        return float(value)

    def _validate_record(self, key: str, item: Any, schema: str) -> None:
        if not isinstance(key, str) or not key:
            raise VaultError("Vault item names must be non-empty strings.")
        if not isinstance(item, dict):
            raise VaultError(f"Vault item {key!r} must be a JSON object.")
        if item.get("name") != key:
            raise VaultError(f"Vault item {key!r} has inconsistent name metadata.")
        try:
            if self._normalize_name(key) != key:
                raise ValueError("Name is not normalized")
        except (ValueError, TypeError) as exc:
            raise VaultError("Vault item name is invalid.") from exc
        self._finite_timestamp(item.get("unlock_timestamp"), "unlock_timestamp")

        mode = item.get("mode")
        if not isinstance(mode, str) or mode not in {"simple", "tlock"}:
            raise VaultError(f"Vault item {key!r} has unsupported mode {mode!r}.")
        entry_type = item.get("type", "text")
        if not isinstance(entry_type, str) or entry_type not in {
            "text",
            "file",
            "folder",
            "large_file",
        }:
            raise VaultError(f"Vault item {key!r} has unsupported type {entry_type!r}.")
        if "permanent" in item and not isinstance(item["permanent"], bool):
            raise VaultError(f"Vault item {key!r} has a non-boolean permanent flag.")

        if entry_type == "large_file":
            self._enc_path(item.get("enc_id"))
            if not isinstance(item.get("original_filename"), str):
                raise VaultError(f"Large-file item {key!r} has no original filename.")
        elif not isinstance(item.get("secret_enc"), str):
            raise VaultError(f"Vault item {key!r} has no encrypted secret payload.")

        if mode == "simple":
            key_fields = {"wrapped_dek_simple", "wrapped_dek", "wrapped_file_key"}
            if (
                not any(isinstance(item.get(field), str) for field in key_fields)
                and entry_type == "large_file"
            ):
                raise VaultError(f"Simple large-file item {key!r} has no wrapped key.")
        elif mode == "tlock":
            target_round = item.get("target_round")
            if (
                isinstance(target_round, bool)
                or not isinstance(target_round, int)
                or target_round < 1
            ):
                raise VaultError(f"Tlock item {key!r} has an invalid target round.")
            wrapped = item.get("wrapped_dek")
            if not isinstance(wrapped, Mapping):
                raise VaultError(f"Tlock item {key!r} has no wrapped DEK bundle.")
            if wrapped.get("target_round") != target_round:
                raise VaultError(f"Tlock item {key!r} has conflicting target rounds.")
            if wrapped.get("chain_hash") != CHAIN_HASH:
                raise VaultError(f"Tlock item {key!r} is not pinned to quicknet.")
            if wrapped.get("version") == TLockEngine.FORMAT_VERSION:
                try:
                    TLockEngine.validate_bundle_fields(wrapped)
                except TLockError as exc:
                    raise VaultError(f"Tlock item {key!r} is malformed: {exc}") from exc
                anchor_round = item.get("anchor_round")
                if (
                    isinstance(anchor_round, bool)
                    or not isinstance(anchor_round, int)
                    or not 1 <= anchor_round < target_round
                ):
                    raise VaultError(f"Tlock item {key!r} has an invalid anchor round.")
                expected_release = DrandClient.round_to_time(target_round)
                if float(item["unlock_timestamp"]) != expected_release:
                    raise VaultError(
                        f"Tlock item {key!r} has a release time that conflicts with its target round."
                    )
            elif wrapped.get("version") != "tlock-v1":
                raise VaultError(f"Tlock item {key!r} has an unknown bundle version.")
            cached = item.get("round_signature")
            if cached is not None:
                if not isinstance(cached, str) or len(cached) != 96:
                    raise VaultError(
                        f"Tlock item {key!r} has an invalid cached signature."
                    )
                try:
                    bytes.fromhex(cached)
                except ValueError as exc:
                    raise VaultError(
                        f"Tlock item {key!r} has a non-hex cached signature."
                    ) from exc

    def _validate_document(self, data: Any) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise VaultError("Invalid vault format: root must be a JSON object.")
        if set(data) != {"schema", "items"}:
            raise VaultError("Invalid vault format: unexpected or missing root fields.")
        schema = data.get("schema")
        if not isinstance(schema, str) or schema not in self.SUPPORTED_SCHEMAS:
            raise VaultError(
                f"Unsupported vault schema: {schema!r}. Export with the earlier application before upgrading; this file has not been modified."
            )
        items = data.get("items")
        if not isinstance(items, dict):
            raise VaultError("Invalid vault format: 'items' must be a JSON object.")
        for key, item in items.items():
            self._validate_record(key, item, schema)
        return data

    # -- inter-process persistence -----------------------------------------

    def _ensure_folder(self) -> None:
        """Create the vault folder, private to this user when it is new."""
        self.file_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    @contextmanager
    def _exclusive_lock(self) -> Iterator[None]:
        """Serialize read-modify-write transactions across local processes."""
        self._ensure_folder()
        lock_path = self.file_path.with_name(f".{self.file_path.name}.lock")
        if lock_path.is_symlink():
            raise VaultError("Vault lock must not be a symbolic link.")
        with open(lock_path, "a+b") as lock_file:
            if lock_file.seek(0, os.SEEK_END) == 0:
                lock_file.write(b"\0")
                lock_file.flush()
            lock_file.seek(0)
            if sys.platform == "win32":
                import msvcrt

                acquire = lambda: msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
                self._acquire_lock(acquire)
                try:
                    yield
                finally:
                    lock_file.seek(0)
                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                self._acquire_lock(
                    lambda: fcntl.flock(
                        lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB
                    )
                )
                try:
                    yield
                finally:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def _acquire_lock(self, acquire) -> None:
        deadline = time.monotonic() + self.LOCK_TIMEOUT_SECONDS
        while True:
            try:
                acquire()
                return
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise VaultBusyError(
                        "Vault is busy; lock acquisition timed out."
                    ) from exc
                time.sleep(0.05)

    @staticmethod
    def _check_sealing_round(target_round: int) -> None:
        """Fail closed if sealing has consumed the remaining round budget."""
        try:
            latest = DrandClient.get_latest_round()
        except DrandError as exc:
            raise VaultOfflineError(
                f"Cannot verify the sealing deadline: {exc}"
            ) from exc
        if target_round <= latest["round"] + 2:
            raise VaultDeadlineError(
                "Sealing deadline is too close or has passed; retry the lock."
            )

    def _compute_vault_hmac(self, data: Mapping[str, Any]) -> str:
        clean = {
            "schema": data.get("schema", self.SCHEMA),
            "items": data.get("items", {}),
        }
        # Keep the historical default ASCII escaping: changing this would make
        # otherwise-valid v5/v6 vaults with non-ASCII names fail authentication.
        canonical = json.dumps(clean, sort_keys=True, separators=(",", ":"))
        return _hmac.new(
            self._vault_integrity_key, canonical.encode("utf-8"), hashlib.sha256
        ).hexdigest()

    @staticmethod
    def _compute_hmac_with_key(data: Mapping[str, Any], key: bytes) -> str:
        clean = {"schema": data.get("schema"), "items": data.get("items", {})}
        canonical = json.dumps(clean, sort_keys=True, separators=(",", ":"))
        return _hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    def _read_document(self) -> tuple[dict[str, Any], Any] | None:
        """Parse the vault without authenticating it; ``None`` when it is absent."""
        if not self.file_path.exists():
            return None
        try:
            if self.file_path.stat().st_size == 0:
                raise VaultError(
                    "Existing vault is empty or truncated; restore a backup."
                )
            if self.file_path.stat().st_size > self.MAX_VAULT_BYTES:
                raise VaultError("Vault exceeds the supported metadata size limit.")
            with open(self.file_path, "r", encoding="utf-8") as stream:
                document = json.load(stream)
        except (OSError, ValueError) as exc:
            raise VaultError(f"Vault file is corrupted or unreadable: {exc}") from exc
        if not isinstance(document, dict):
            raise VaultError("Invalid vault format: root must be a JSON object.")
        data = {key: value for key, value in document.items() if key != "_hmac"}
        return data, document.get("_hmac")

    def _load_raw(self) -> dict[str, Any]:
        """Load, authenticate, and structurally validate the vault fail-closed."""
        document = self._read_document()
        if document is None:
            return {"schema": self.SCHEMA, "items": {}}
        data, stored_hmac = document
        if stored_hmac is None:
            if data.get("items"):
                raise VaultError(
                    "Vault integrity verification failed: unsigned non-empty vault."
                )
            return self._validate_document(data)
        if not isinstance(stored_hmac, str) or len(stored_hmac) != 64:
            raise VaultError("Vault integrity tag has an invalid format.")
        try:
            if len(bytes.fromhex(stored_hmac)) != 32:
                raise ValueError("Incorrect HMAC length")
        except ValueError as exc:
            raise VaultError("Vault integrity tag must be 32 bytes of hex.") from exc
        self._authenticate(data, stored_hmac)
        return self._validate_document(data)

    def _authenticate(self, data: Mapping[str, Any], stored_hmac: str) -> None:
        """Verify the metadata tag with the stable seed or an earlier release's.

        A vault signed with an earlier seed is accepted as is; the next write
        re-signs it with the stable seed. Nothing is written here.
        """
        if _hmac.compare_digest(self._compute_vault_hmac(data), stored_hmac):
            return
        for seed in self._previous_seeds():
            tag = self._compute_hmac_with_key(data, self._integrity_key(seed))
            if _hmac.compare_digest(tag, stored_hmac):
                self._machine_seed = seed
                return
        raise VaultIntegrityError(
            "Vault integrity check failed; the file changed or belongs to a different device."
        )

    def _save_raw(
        self, payload: Mapping[str, Any], *, sealing_deadline: float | None = None
    ) -> None:
        """Durably replace the vault through a unique same-directory temp file."""
        data = {
            "schema": self.SCHEMA,
            "items": {
                name: {k: v for k, v in item.items() if k != "permanent"}
                for name, item in payload.get("items", {}).items()
            },
        }
        self._validate_document(data)
        document = dict(data)
        document["_hmac"] = self._compute_vault_hmac(data)
        encoded = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
        if len(encoded.encode("utf-8")) > self.MAX_VAULT_BYTES:
            raise VaultError("Vault exceeds the supported metadata size limit.")

        self._ensure_folder()
        parent = self.file_path.parent
        descriptor, temp_name = tempfile.mkstemp(
            prefix=f".{self.file_path.name}.", suffix=".tmp", dir=parent
        )
        temp_path = Path(temp_name)
        try:
            if os.name != "nt":
                try:
                    os.chmod(temp_path, 0o600)
                except OSError:
                    pass
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
                descriptor = -1
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            if sealing_deadline is not None and time.monotonic() >= sealing_deadline:
                raise VaultDeadlineError(
                    "Sealing deadline elapsed before commit; retry the lock."
                )
            self._replace_file(temp_path, self.file_path)
            if os.name != "nt":
                try:
                    os.chmod(self.file_path, 0o600)
                except OSError:
                    pass
            if os.name != "nt":
                directory_fd = os.open(parent, os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                except OSError as exc:
                    if exc.errno not in _DIRECTORY_SYNC_UNSUPPORTED:
                        raise
                finally:
                    os.close(directory_fd)
        except BaseException:  # including Ctrl+C: never leave a partial file
            if descriptor >= 0:
                os.close(descriptor)
            temp_path.unlink(missing_ok=True)
            raise

    @staticmethod
    def _replace_file(source: Path, destination: Path) -> None:
        """Atomic rename that waits out a brief Windows sharing violation.

        Another process reading the vault (the desktop app, antivirus, a sync
        client) makes the rename fail there for a moment.
        """
        attempts = 10 if os.name == "nt" else 1
        for attempt in range(1, attempts + 1):
            try:
                os.replace(source, destination)
                return
            except PermissionError:
                if attempt == attempts:
                    raise
                time.sleep(0.05)

    def _may_reference(self, enc_id: str) -> bool:
        """Whether the saved vault mentions a payload; ``True`` when unsure."""
        try:
            return enc_id.encode("ascii") in self.file_path.read_bytes()
        except FileNotFoundError:
            return False
        except OSError:
            return True

    # -- key derivation and file format ------------------------------------

    def _derive_key_simple(
        self,
        unlock_timestamp: float,
        *,
        version: int = 2,
        legacy_machine: bool = False,
        machine_seed: bytes | None = None,
    ) -> bytes:
        if machine_seed is None:
            machine_seed = (
                self._get_legacy_machine_id() if legacy_machine else self._machine_seed
            )
        salt = machine_seed + str(unlock_timestamp).encode("utf-8")
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(), length=32, salt=salt, iterations=500_000
        )
        label = b"simple-mode-v1" if version == 1 else b"simple-mode-v2"
        return base64.urlsafe_b64encode(kdf.derive(label))

    @staticmethod
    def _file_keys(file_key: bytes, *, legacy: bool) -> tuple[bytes, bytes]:
        if legacy:
            return file_key[:32], file_key
        material = HKDF(
            algorithm=hashes.SHA256(),
            length=64,
            salt=b"GodsHands-file-v2",
            info=b"AES-CTR-HMAC-SHA256 key separation",
        ).derive(file_key)
        return material[:32], material[32:]

    def _stream_encrypt_file(
        self, source: Path, destination: Path, file_key: bytes
    ) -> None:
        """Write the v2 encrypt-then-MAC streaming payload format."""
        encryption_key, mac_key = self._file_keys(file_key, legacy=False)
        iv = os.urandom(16)
        encryptor = Cipher(algorithms.AES(encryption_key), modes.CTR(iv)).encryptor()
        mac = _hmac.new(mac_key, digestmod=hashlib.sha256)
        mac.update(self.ENC_MAGIC + iv)

        try:
            with open(destination, "xb") as output:
                if os.name != "nt":
                    try:
                        os.chmod(destination, 0o600)
                    except OSError:
                        pass
                output.write(self.ENC_MAGIC)
                output.write(iv)
                mac_offset = output.tell()
                output.write(b"\0" * 32)
                with open(source, "rb") as input_stream:
                    while chunk := input_stream.read(self.CHUNK_SIZE):
                        ciphertext = encryptor.update(chunk)
                        mac.update(ciphertext)
                        output.write(ciphertext)
                tail = encryptor.finalize()
                if tail:
                    mac.update(tail)
                    output.write(tail)
                output.seek(mac_offset)
                output.write(mac.digest())
                output.flush()
                os.fsync(output.fileno())
        except BaseException:  # including Ctrl+C: never leave a partial file
            destination.unlink(missing_ok=True)
            raise

    @staticmethod
    def _file_identity(path: Path) -> tuple[int, int, int, int]:
        status = path.stat()
        return status.st_dev, status.st_ino, status.st_size, status.st_mtime_ns

    @staticmethod
    def _check_wipeable(requested: Path, source: Path) -> None:
        """Refuse, before locking, a wipe that would reach more than this file."""
        if requested.is_symlink():
            raise ValueError(
                "Refusing to wipe through a symbolic link; pass the file itself."
            )
        if source.stat().st_nlink > 1:
            raise ValueError(
                "The source file has other hard links; wiping it would destroy them too."
            )
        if not os.access(source, os.W_OK):
            raise ValueError("The source file is read-only, so it cannot be wiped.")

    def _wipe_source(self, source: Path, expected: tuple[int, int, int, int]) -> None:
        """Wipe a committed lock's source unless it changed after encryption began."""
        try:
            unchanged = self._file_identity(source) == expected
        except OSError as exc:
            raise VaultError(
                f"The lock was created, but the source could not be re-checked, so it was not wiped: {exc}"
            ) from exc
        if not unchanged:
            raise VaultError(
                "The lock was created, but the source changed after encryption began, so it was not wiped."
            )
        self._shred_file(source)

    @staticmethod
    def _shred_file(path: Path) -> None:
        """Overwrite a file in place, then delete it. Best effort only.

        SSD wear levelling, copy-on-write or journaling filesystems, snapshots,
        backups and sync clients can keep earlier copies that this cannot reach.
        """
        target = Path(path).resolve()
        if not target.is_file():
            return
        try:
            size = target.stat().st_size
            if size > 0:
                with open(target, "r+b") as stream:
                    # Pass 1: Cryptographic pseudorandom overwrite
                    remaining = size
                    while remaining > 0:
                        chunk = min(remaining, 1024 * 1024)
                        stream.write(os.urandom(chunk))
                        remaining -= chunk
                    stream.flush()
                    os.fsync(stream.fileno())

                    # Pass 2: Zero overwrite
                    stream.seek(0)
                    zero_buf = b"\0" * min(size, 1024 * 1024)
                    remaining = size
                    while remaining > 0:
                        chunk = min(remaining, len(zero_buf))
                        stream.write(zero_buf[:chunk])
                        remaining -= chunk
                    stream.flush()
                    os.fsync(stream.fileno())
            target.unlink()
        except OSError as exc:
            raise VaultError(
                f"The lock was created, but the source file could not be wiped: {exc}"
            ) from exc

    def _stream_decrypt_file(
        self, source: Path, destination: Path, file_key: bytes
    ) -> None:
        """Authenticate first, then decrypt to an exclusive no-clobber destination."""
        destination = Path(destination)
        if destination.exists() or destination.is_symlink():
            raise VaultError(f"Destination already exists: {destination}")
        if not destination.parent.is_dir():
            raise VaultOutputError(
                f"Destination directory does not exist: {destination.parent}"
            )

        temp_path: Path | None = None
        try:
            with open(source, "rb") as input_stream:
                magic = input_stream.read(4)
                if magic not in {self.ENC_MAGIC, self.ENC_MAGIC_V1}:
                    raise VaultError("Invalid encrypted-file header.")
                iv = input_stream.read(16)
                stored_mac = input_stream.read(32)
                if len(iv) != 16 or len(stored_mac) != 32:
                    raise VaultError("Encrypted-file header is truncated.")
                payload_offset = input_stream.tell()
                legacy = magic == self.ENC_MAGIC_V1
                encryption_key, mac_key = self._file_keys(file_key, legacy=legacy)

                first_mac = _hmac.new(mac_key, digestmod=hashlib.sha256)
                first_mac.update(iv if legacy else magic + iv)
                while chunk := input_stream.read(self.CHUNK_SIZE):
                    first_mac.update(chunk)
                if not _hmac.compare_digest(first_mac.digest(), stored_mac):
                    raise VaultError("Encrypted-file HMAC verification failed.")

                input_stream.seek(payload_offset)
                decryptor = Cipher(
                    algorithms.AES(encryption_key), modes.CTR(iv)
                ).decryptor()
                second_mac = _hmac.new(mac_key, digestmod=hashlib.sha256)
                second_mac.update(iv if legacy else magic + iv)
                # A fixed prefix: adding to the output's own name could exceed the
                # filesystem's limit for a name that is itself valid.
                descriptor, temp_name = tempfile.mkstemp(
                    prefix=".godshands-",
                    suffix=".tmp",
                    dir=destination.parent,
                )
                temp_path = Path(temp_name)
                if os.name != "nt":
                    try:
                        os.chmod(temp_path, 0o600)
                    except OSError:
                        pass
                with os.fdopen(descriptor, "wb") as output:
                    while chunk := input_stream.read(self.CHUNK_SIZE):
                        second_mac.update(chunk)
                        output.write(decryptor.update(chunk))
                    output.write(decryptor.finalize())
                    output.flush()
                    os.fsync(output.fileno())

                if not _hmac.compare_digest(second_mac.digest(), stored_mac):
                    raise VaultError("Encrypted file changed during decryption.")
            try:
                os.link(temp_path, destination)
            except FileExistsError as exc:
                raise VaultError(f"Destination already exists: {destination}") from exc
            except OSError as exc:
                if destination.exists() or destination.is_symlink():
                    raise VaultError(
                        f"Destination already exists: {destination}"
                    ) from exc
                is_unsupported = (
                    getattr(exc, "errno", None) in _LINK_FALLBACK_ERRNOS
                    or getattr(exc, "winerror", None) in _LINK_FALLBACK_WINERRORS
                )
                if not is_unsupported:
                    raise VaultOutputError(
                        f"Could not atomically create the output without overwriting it: {exc}"
                    ) from exc
                self._copy_exclusively(temp_path, destination)
            temp_path.unlink()
            temp_path = None
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)

    def _copy_exclusively(self, source: Path, destination: Path) -> None:
        """Copy to a new private file, removing it again if the copy is cut short."""
        try:
            output = open(  # noqa: SIM115 - closed by the with block below
                destination,
                "xb",
                opener=lambda path, flags: os.open(path, flags, 0o600),
            )
        except FileExistsError as exc:
            raise VaultError(f"Destination already exists: {destination}") from exc
        except OSError as exc:
            raise VaultOutputError(f"Could not create the output: {exc}") from exc
        try:
            with output, open(source, "rb") as stream:
                while chunk := stream.read(self.CHUNK_SIZE):
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
        except BaseException as exc:
            destination.unlink(missing_ok=True)
            if isinstance(exc, OSError):
                raise VaultOutputError(f"Could not write the output: {exc}") from exc
            raise

    # -- record key resolution ---------------------------------------------

    @staticmethod
    def _try_fernet(token: str, key: bytes) -> bytes | None:
        try:
            return Fernet(key).decrypt(token.encode("utf-8"))
        except (InvalidToken, ValueError, TypeError):
            return None

    def _soft_lock_seeds(self) -> list[bytes]:
        """Device seeds that may have derived a soft-lock key here, likeliest first.

        Soft-lock keys stay bound to the seed that created them, which need not
        be the seed currently signing the vault metadata.
        """
        return list(dict.fromkeys((self._machine_seed, *self._previous_seeds())))

    def _simple_key(self, item: Mapping[str, Any]) -> bytes:
        unlock_timestamp = float(item["unlock_timestamp"])
        now = time.time()
        if now < unlock_timestamp:
            raise VaultLockedError(
                "This is a soft lock and its local timer has not expired.",
                unlock_timestamp - now,
            )
        seeds = self._soft_lock_seeds()

        if isinstance(item.get("wrapped_dek_simple"), str):
            for seed in seeds:
                key = self._derive_key_simple(
                    unlock_timestamp, version=2, machine_seed=seed
                )
                dek = self._try_fernet(item["wrapped_dek_simple"], key)
                if dek is not None:
                    return dek
            raise VaultError("Wrapped key authentication failed.")

        wrapped = item.get("wrapped_file_key") or item.get("wrapped_dek")
        if isinstance(wrapped, str):
            for seed in (self._get_legacy_machine_id(), *seeds):
                key = self._derive_key_simple(
                    unlock_timestamp, version=1, machine_seed=seed
                )
                dek = self._try_fernet(wrapped, key)
                if dek is not None:
                    return dek
            raise VaultError(
                "Legacy soft-lock key could not be recovered on this device."
            )

        # Pre-envelope text entries used the derived key directly; the secret
        # itself identifies the seed. Otherwise reveal reports the failure.
        secret = item.get("secret_enc")
        if isinstance(secret, str):
            for seed in seeds:
                key = self._derive_key_simple(
                    unlock_timestamp, version=1, machine_seed=seed
                )
                if self._try_fernet(secret, key) is not None:
                    return key
        return self._derive_key_simple(unlock_timestamp, version=1)

    def _tlock_key(self, item: Mapping[str, Any]) -> tuple[bytes, bytes | None]:
        signature: bytes | None
        target_round = int(item["target_round"])
        wrapped = item["wrapped_dek"]
        if wrapped.get("version") == "tlock-v1":
            raise VaultError(
                "This entry uses the unrecoverable tlock-v1 hash domain. No genuine "
                "quicknet signature can decrypt it; restore the original plaintext "
                "from a separate backup if one exists."
            )
        cached = item.get("round_signature")
        if isinstance(cached, str):
            signature = bytes.fromhex(cached)
            try:
                return TLockEngine.decrypt_dek(wrapped, signature), None
            except TLockError as exc:
                raise VaultError(
                    f"Cached quicknet signature or bundle is invalid: {exc}"
                ) from exc

        try:
            signature = DrandClient.get_round_signature(target_round)
        except DrandOfflineError as exc:
            raise VaultOfflineError(
                f"No verified quicknet signature is available for round #{target_round}: {exc}"
            ) from exc
        except DrandError as exc:
            raise VaultOfflineError(f"Quicknet lookup failed: {exc}") from exc
        if signature is None:
            remaining = DrandClient.round_to_time(target_round) - time.time()
            raise VaultLockedError(
                f"Quicknet round #{target_round} has not been published.",
                remaining,
                target_round,
            )
        try:
            return TLockEngine.decrypt_dek(wrapped, signature), signature
        except TLockError as exc:
            raise VaultError(f"Tlock bundle could not be decrypted: {exc}") from exc

    def _entry_key(self, item: Mapping[str, Any]) -> tuple[bytes, bytes | None]:
        mode = item.get("mode")
        if mode == "simple":
            return self._simple_key(item), None
        if mode == "tlock":
            return self._tlock_key(item)
        raise VaultError(f"Unsupported lock mode: {mode!r}.")

    def _cache_signature(self, name: str, target_round: int, signature: bytes) -> None:
        """Best-effort cache of already-public, locally verified release material."""
        try:
            with self._exclusive_lock():
                data = self._load_raw()
                current = data["items"].get(name)
                if (
                    current is None
                    or current.get("mode") != "tlock"
                    or current.get("target_round") != target_round
                ):
                    return
                TLockEngine.verify_round_signature(target_round, signature)
                current["round_signature"] = signature.hex()
                self._save_raw(data)
        except (OSError, VaultError, TLockError):
            # Caching is an availability optimization; a successful reveal must not
            # be turned into failure merely because the cache could not be written.
            return

    # -- public operations --------------------------------------------------

    @staticmethod
    def _record_revision(item: Mapping[str, Any]) -> str:
        """Identify a record without invalidating selection when its public cache changes."""
        stable = {
            key: value
            for key, value in item.items()
            if key not in {"round_signature", "permanent"}
        }
        return hashlib.sha256(
            json.dumps(stable, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    def inspect_items(self) -> list[dict[str, Any]]:
        """Authenticated, non-secret metadata for application frontends.

        This does not fetch release material or claim a timer proves availability.
        Ciphertext, wrapped keys, signatures and device identifiers never leave here.
        """
        data = self._load_raw()
        result = []
        for name, item in data["items"].items():
            wrapped = item.get("wrapped_dek")
            file_size = None
            payload_missing = False
            if item.get("type") == "large_file":
                payload = self._enc_path(item["enc_id"])
                try:
                    payload_size = payload.stat().st_size
                    payload_missing = payload_size < self.ENC_HEADER_SIZE
                    file_size = (
                        None if payload_missing else payload_size - self.ENC_HEADER_SIZE
                    )
                except FileNotFoundError:
                    payload_missing = True
            result.append(
                {
                    "name": name,
                    "revision": self._record_revision(item),
                    "type": item.get("type", "text"),
                    "mode": item["mode"],
                    "unlock_timestamp": item["unlock_timestamp"],
                    "target_round": item.get("target_round"),
                    "anchor_round": item.get("anchor_round"),
                    "filename": item.get("original_filename") or item.get("filename"),
                    "file_size": file_size,
                    "payload_missing": payload_missing,
                    "bundle_version": wrapped.get("version")
                    if isinstance(wrapped, dict)
                    else None,
                    "has_cached_signature": isinstance(
                        item.get("round_signature"), str
                    ),
                    "schema": data["schema"],
                }
            )
        return result

    def check_release(self, name: str, *, fetch: bool = False) -> dict[str, Any]:
        """Verify availability without decrypting plaintext or writing the vault."""
        name = self._normalize_name(name)
        data = self._load_raw()
        item = data["items"].get(name)
        if item is None:
            raise FileNotFoundError("Entry not found.")
        revision = self._record_revision(item)
        if item["mode"] == "simple":
            return {
                "revision": revision,
                "available": time.time() >= item["unlock_timestamp"],
                "verification": "legacy_local_timer",
            }
        if item["wrapped_dek"].get("version") == "tlock-v1":
            raise VaultError("This entry uses the unrecoverable tlock-v1 hash domain.")
        target = int(item["target_round"])
        cached = item.get("round_signature")
        if cached is not None:
            try:
                TLockEngine.verify_round_signature(target, bytes.fromhex(cached))
            except (ValueError, TypeError, TLockError) as exc:
                raise VaultError("Cached quicknet signature is invalid.") from exc
            return {
                "revision": revision,
                "available": True,
                "verification": "cached_verified",
            }
        if not fetch:
            return {
                "revision": revision,
                "available": False,
                "verification": "not_checked",
            }
        try:
            signature = DrandClient.get_round_signature(target)
        except DrandError as exc:
            raise VaultOfflineError(
                "Verified release material is unavailable."
            ) from exc
        return {
            "revision": revision,
            "available": signature is not None,
            "verification": "relay_verified"
            if signature is not None
            else "not_published",
        }

    def _require_free_name(self, name: str) -> None:
        """Fail before slow work; the locked transaction checks again."""
        if name in self._load_raw()["items"]:
            raise ValueError(f"An entry named {name!r} already exists.")

    def lock(
        self,
        name: str,
        secret: str,
        days: float,
        type: str = "text",
        filename: str | None = None,
        *,
        unlock_at: float | None = None,
    ) -> dict[str, Any]:
        """Create a text/embedded record and return non-secret lock metadata.

        ``unlock_at`` is an exact wall-clock time that replaces ``days`` once
        encryption is done; ``days`` is still validated.
        """
        name = self._normalize_name(name)
        days = self._validate_duration(days)
        if not isinstance(secret, str):
            raise TypeError("Secret must be text.")
        if type not in {"text", "file", "folder"}:
            raise ValueError("Embedded entry type must be text, file, or folder.")
        secret_bytes = secret.encode("utf-8")
        if len(secret_bytes) > self.MAX_SECRET_BYTES:
            raise ValueError(
                f"Secret exceeds maximum size ({self.MAX_SECRET_BYTES // (1024 * 1024)} MB)."
            )

        self._require_free_name(name)

        dek = os.urandom(32)
        secret_encrypted = (
            Fernet(base64.urlsafe_b64encode(dek)).encrypt(secret_bytes).decode()
        )
        try:
            criteria = DrandClient.get_lock_criteria(
                self._lock_seconds(days, unlock_at)
            )
        except DrandError as exc:
            raise VaultOfflineError(
                f"A live verified quicknet anchor is required to create this lock: {exc}"
            ) from exc
        target_round = criteria["target_round"]
        sealing_deadline = time.monotonic() + DrandClient._SEALING_MARGIN_SECONDS
        record: dict[str, Any] = {
            "name": name,
            "secret_enc": secret_encrypted,
            "wrapped_dek": TLockEngine.encrypt_dek(dek, target_round),
            "target_round": target_round,
            "anchor_round": criteria["anchor_round"],
            "unlock_timestamp": criteria["unlock_timestamp"],
            "type": type,
            "filename": Path(filename).name if filename else None,
            "mode": "tlock",
        }

        with self._exclusive_lock():
            data = self._load_raw()
            if name in data["items"]:
                raise ValueError(f"An entry named {name!r} already exists.")
            self._check_sealing_round(target_round)
            data["items"][name] = record
            self._save_raw(data, sealing_deadline=sealing_deadline)
        return {
            "name": name,
            "mode": record["mode"],
            "unlock_timestamp": record["unlock_timestamp"],
            "target_round": record.get("target_round"),
        }

    def lock_large(
        self,
        name: str,
        src_path: Path,
        original_filename: str,
        days: float,
        *,
        wipe_source: bool = False,
        unlock_at: float | None = None,
    ) -> dict[str, Any]:
        """Encrypt a file in bounded memory, then atomically add its metadata.

        With ``wipe_source`` the source is overwritten and deleted (best effort)
        only after the lock commits, and only if it did not change meanwhile.
        """
        name = self._normalize_name(name)
        days = self._validate_duration(days)
        requested = Path(src_path).expanduser()
        source = requested.resolve()
        if source.is_dir():
            raise ValueError(
                f"{str(src_path)!r} is a folder. Pack it into one file, such as a "
                ".zip, and lock that."
            )
        if not source.is_file():
            raise FileNotFoundError(f"Source file not found: {src_path}")
        safe_filename = Path(str(original_filename)).name
        if not safe_filename or safe_filename in {".", ".."}:
            raise ValueError("Original filename is invalid.")
        self._require_storable(safe_filename, "The file's name")
        expected_source: tuple[int, int, int, int] | None = None
        if wipe_source:
            self._check_wipeable(requested, source)
            expected_source = self._file_identity(source)
        self._require_free_name(name)

        file_key = os.urandom(32)
        enc_id = str(uuid.uuid4())
        final_payload = self._enc_path(enc_id)
        self._ensure_folder()
        staged_payload = final_payload.with_name(f".{enc_id}.{uuid.uuid4().hex}.tmp")
        self._stream_encrypt_file(source, staged_payload, file_key)

        try:
            try:
                criteria = DrandClient.get_lock_criteria(
                    self._lock_seconds(days, unlock_at)
                )
            except DrandError as exc:
                raise VaultOfflineError(
                    f"A live verified quicknet anchor is required to create this lock: {exc}"
                ) from exc
            target_round = criteria["target_round"]
            sealing_deadline = time.monotonic() + DrandClient._SEALING_MARGIN_SECONDS
            record: dict[str, Any] = {
                "name": name,
                "enc_id": enc_id,
                "wrapped_dek": TLockEngine.encrypt_dek(file_key, target_round),
                "target_round": target_round,
                "anchor_round": criteria["anchor_round"],
                "unlock_timestamp": criteria["unlock_timestamp"],
                "original_filename": safe_filename,
                "type": "large_file",
                "mode": "tlock",
            }

            with self._exclusive_lock():
                data = self._load_raw()
                if name in data["items"]:
                    raise ValueError(f"An entry named {name!r} already exists.")
                self._check_sealing_round(target_round)
                self._replace_file(staged_payload, final_payload)
                data["items"][name] = record
                self._save_raw(data, sealing_deadline=sealing_deadline)
        except BaseException:
            staged_payload.unlink(missing_ok=True)
            # Saving can commit and still report a failure afterwards, so keep any
            # payload the vault may point to. Without its record it is just waste.
            if not self._may_reference(enc_id):
                final_payload.unlink(missing_ok=True)
            raise

        if expected_source is not None:
            self._wipe_source(source, expected_source)

        return {
            "name": name,
            "mode": record["mode"],
            "unlock_timestamp": record["unlock_timestamp"],
            "target_round": record.get("target_round"),
        }

    def get_all_locks(self) -> list[dict[str, Any]]:
        data = self._load_raw()
        now = time.time()
        result = []
        for name, item in data["items"].items():
            unlock_timestamp = float(item["unlock_timestamp"])
            remaining = max(0.0, unlock_timestamp - now)
            result.append(
                {
                    "name": name,
                    "is_locked": remaining > 0,
                    "time_remaining": remaining,
                    "unlock_timestamp": unlock_timestamp,
                    "target_round": item.get("target_round"),
                    "mode": item.get("mode"),
                    "type": item.get("type", "text"),
                    "filename": item.get("original_filename") or item.get("filename"),
                    "bundle_version": (
                        item.get("wrapped_dek", {}).get("version")
                        if isinstance(item.get("wrapped_dek"), dict)
                        else None
                    ),
                }
            )
        return result

    def reveal(
        self, name: str, *, expected_revision: str | None = None
    ) -> dict[str, Any]:
        name = self._normalize_name(name)
        data = self._load_raw()
        item = data["items"].get(name)
        if item is None:
            raise FileNotFoundError(f"Entry {name!r} not found.")
        if (
            expected_revision is not None
            and self._record_revision(item) != expected_revision
        ):
            raise VaultError("Entry changed; refresh before revealing again.")
        if item.get("type") == "large_file":
            raise VaultError(f"Entry {name!r} is a large file; use reveal_to_file().")

        key, new_signature = self._entry_key(item)
        try:
            if item.get("mode") == "simple" and not any(
                field in item
                for field in ("wrapped_dek_simple", "wrapped_dek", "wrapped_file_key")
            ):
                plaintext = Fernet(key).decrypt(item["secret_enc"].encode("utf-8"))
            else:
                plaintext = Fernet(base64.urlsafe_b64encode(key)).decrypt(
                    item["secret_enc"].encode("utf-8")
                )
            secret = plaintext.decode("utf-8")
        except (InvalidToken, UnicodeDecodeError, ValueError, TypeError) as exc:
            raise VaultError(
                "Secret authentication failed; record is damaged or on the wrong device."
            ) from exc
        if new_signature is not None:
            self._cache_signature(name, int(item["target_round"]), new_signature)
        return {
            "name": name,
            "secret": secret,
            "type": item.get("type", "text"),
            "filename": item.get("filename"),
        }

    def reveal_to_file(
        self, name: str, dst_path: Path, *, expected_revision: str | None = None
    ) -> None:
        name = self._normalize_name(name)
        data = self._load_raw()
        item = data["items"].get(name)
        if item is None:
            raise FileNotFoundError(f"Entry {name!r} not found.")
        if (
            expected_revision is not None
            and self._record_revision(item) != expected_revision
        ):
            raise VaultError("Entry changed; refresh before recovering again.")
        if item.get("type") != "large_file":
            raise VaultError(f"Entry {name!r} is not a large-file lock.")
        encrypted_file = self._enc_path(item["enc_id"])
        if not encrypted_file.is_file() or encrypted_file.is_symlink():
            raise VaultError(
                f"Encrypted payload is missing or unsafe for entry {name!r}."
            )

        file_key, new_signature = self._entry_key(item)
        self._stream_decrypt_file(encrypted_file, Path(dst_path), file_key)
        if new_signature is not None:
            self._cache_signature(name, int(item["target_round"]), new_signature)

    def delete_lock(self, name: str, *, expected_revision: str | None = None) -> bool:
        """Remove an entry; delete the referenced payload after metadata commits."""
        name = self._normalize_name(name)
        if not self.file_path.exists():
            return False
        payload: Path | None = None
        with self._exclusive_lock():
            data = self._load_raw()
            item = data["items"].get(name)
            if item is None:
                return False
            if (
                expected_revision is not None
                and self._record_revision(item) != expected_revision
            ):
                raise VaultError("Entry changed; refresh and confirm deletion again.")
            if item.get("type") == "large_file":
                payload = self._enc_path(item["enc_id"])
            del data["items"][name]
            self._save_raw(data)
        if payload is not None:
            try:
                payload.unlink(missing_ok=True)
            except OSError as exc:
                raise VaultError(
                    f"Metadata was removed, but encrypted payload cleanup failed: {exc}"
                ) from exc
        return True

    def rebind_device(self) -> bool:
        """Re-sign a vault whose device binding does not verify on this computer.

        Use only on explicit request, after moving a vault or a change to this
        computer's hardware identity. This single rewrite skips the metadata tag;
        the document must still be a valid schema-7 vault, and every entry keeps
        its own authentication. Returns ``False`` when nothing needed re-signing.
        """
        with self._exclusive_lock():
            try:
                self._load_raw()
                return False
            except VaultIntegrityError:
                pass
            document = self._read_document()
            if document is None:
                return False
            data = self._validate_document(document[0])
            # Ordinary loads rely on the tag for this; here nothing vouches for it.
            for name, item in data["items"].items():
                wrapped = item.get("wrapped_dek")
                if (
                    isinstance(wrapped, Mapping)
                    and wrapped.get("version") == TLockEngine.FORMAT_VERSION
                ):
                    try:
                        TLockEngine.validate_bundle(wrapped)
                    except TLockError as exc:
                        raise VaultError(
                            f"Tlock item {name!r} is malformed: {exc}"
                        ) from exc
            self._save_raw(data)
            return True

    def reset(self) -> None:
        """Clear the vault and its referenced payloads, without overwriting source files."""
        payloads: list[Path] = []
        with self._exclusive_lock():
            data = self._load_raw()
            for item in data["items"].values():
                if item.get("type") == "large_file":
                    payloads.append(self._enc_path(item["enc_id"]))
            self._save_raw({"schema": self.SCHEMA, "items": {}})
        for payload in payloads:
            payload.unlink(missing_ok=True)
