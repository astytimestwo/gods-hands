"""Narrow desktop application service; all vault operations stay in Vault.

No raw exception text, plaintext, selected path or item name is logged. Public
results are explicit dictionaries rather than serialized backend objects.
"""

from __future__ import annotations

import json
import math
import os
import re
import secrets
import tempfile
import threading
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol, cast

from . import __version__
from .drand_client import DrandClient, DrandError
from .gui_models import (
    DEFAULT_PREFERENCES,
    ApplicationError,
    ItemState,
    Preferences,
    Problem,
    derive_state,
)
from .tlock_engine import TLockError
from .vault_logic import (
    Vault,
    VaultBusyError,
    VaultDeadlineError,
    VaultError,
    VaultLockedError,
    VaultOfflineError,
    VaultOutputError,
)


class NativeDialogs(Protocol):
    def choose_file(self) -> str | None: ...
    def save_file(self, filename: str) -> str | None: ...


def problem(
    code: str,
    title: str,
    message: str,
    *,
    safety: str = "No data was changed.",
    action: str = "Try again.",
) -> ApplicationError:
    return ApplicationError(Problem(code, title, message, safety, action, code))


def safe_problem(exc: Exception, operation: str) -> Problem:
    """Only fixed, non-sensitive text crosses the GUI error boundary."""
    if isinstance(exc, ApplicationError):
        return exc.problem
    if isinstance(exc, VaultLockedError):
        return problem(
            "LOCKED",
            "This item is still locked",
            "Verified release material is not available yet.",
            action="Wait until the available-after time, then check again.",
        ).problem
    if isinstance(exc, (VaultOfflineError, DrandError)):
        return problem(
            "NETWORK_ERROR",
            "Quicknet is unavailable",
            "Enough verified release material could not be obtained.",
            safety="Existing encrypted data remains in place. Source files are untouched.",
            action="Check your connection and retry. No verification checks will be bypassed.",
        ).problem
    if isinstance(exc, VaultBusyError):
        return problem(
            "VAULT_BUSY",
            "The vault is in use",
            "Another God’s Hands window or command is working on this vault.",
            action="Wait for it to finish, then try again.",
        ).problem
    if isinstance(exc, VaultDeadlineError):
        return problem(
            "SEALING_TIMEOUT",
            "Sealing took too long",
            "The lock was not saved, because it could have opened earlier than you asked.",
            action="Try again. Closing other heavy programs can help.",
        ).problem
    if isinstance(exc, VaultOutputError):
        return problem(
            "DESTINATION_UNAVAILABLE",
            "The file could not be saved there",
            "The folder is missing, full or not writable. The encrypted item is unaffected.",
            action="Choose a different location.",
        ).problem
    if isinstance(exc, VaultError):
        # Match known backend categories, never render the original message.
        message = str(exc).lower()
        if "entry changed" in message:
            return problem(
                "STALE_ITEM",
                "The item changed",
                "The selected record is no longer current.",
                action="Refresh and select it again.",
            ).problem
        if (
            "unsupported vault schema" in message
            or "unsupported schema" in message
            or "tlock-v1" in message
        ):
            return problem(
                "UNSUPPORTED",
                "This format is not supported",
                "This version cannot safely open this vault or entry.",
                safety="Nothing was converted or deleted.",
                action="Use the documented recovery path or a separate original backup.",
            ).problem
        if (
            "different device" in message
            or "wrong device" in message
            or "integrity" in message
        ):
            return problem(
                "INTEGRITY_ERROR",
                "The vault could not be verified",
                "The data may be damaged or belong to a different device. These cannot reliably be distinguished.",
                safety="Do not overwrite this vault. Keep a copy before attempting recovery.",
                action="Use the original device or restore a known-good backup.",
            ).problem
        if "destination already exists" in message:
            return problem(
                "DESTINATION_EXISTS",
                "That destination already exists",
                "Recovery will never overwrite an existing file.",
                action="Choose a different filename or location.",
            ).problem
        if "cleanup failed" in message:
            return problem(
                "CLEANUP_FAILED",
                "The item was removed, but cleanup failed",
                "The metadata was removed; an encrypted payload may remain on disk.",
                safety="The source file was not changed.",
                action="Refresh the vault. Preserve the remaining encrypted file for investigation.",
            ).problem
        return problem(
            "CORRUPTED",
            "The item could not be verified",
            "The vault reported invalid, missing or unavailable data.",
            safety="Keep the encrypted files. Do not replace your backup.",
            action="Refresh; if the problem persists, use a known-good backup.",
        ).problem
    if isinstance(exc, FileExistsError):
        return problem(
            "DESTINATION_EXISTS",
            "That destination already exists",
            "No existing file was overwritten.",
            action="Choose another location.",
        ).problem
    if isinstance(exc, FileNotFoundError):
        return problem(
            "NOT_FOUND",
            "The file or item is no longer available",
            "It may have changed since it was selected.",
            action="Refresh or select the source file again.",
        ).problem
    if isinstance(exc, (ValueError, TypeError)):
        return problem(
            "INVALID_INPUT",
            "Check the details",
            "The name, time or selected content is not valid, or an item with that name already exists.",
            action="Review your input and try again.",
        ).problem
    if isinstance(exc, (OSError, TLockError)):
        return problem(
            "IO_ERROR",
            "The operation could not finish",
            "The local operation did not complete cleanly.",
            safety="A write may have committed before a durability error. Source files were not deleted.",
            action="Refresh before retrying. Preserve the vault and check disk space and permissions.",
        ).problem
    return problem(
        "INTERNAL_ERROR",
        "The operation could not finish",
        "An unexpected local error occurred. Sensitive details were withheld.",
        safety="The final write state is uncertain. Keep the vault files.",
        action="Refresh before retrying. Diagnostic: INTERNAL_ERROR.",
    ).problem


class ExpiringValues:
    """Bounded in-memory capabilities; Python cannot promise secure memory erasure."""

    LIMIT = 32

    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._lock = threading.RLock()
        self._values: dict[str, tuple[float, Any]] = {}

    def put(self, value: Any, ttl: float) -> str:
        with self._lock:
            self.expire()
            # Stay bounded by forgetting the oldest selection, which a newer one
            # has usually replaced. Dicts keep insertion order.
            while len(self._values) >= self.LIMIT:
                del self._values[next(iter(self._values))]
            token = secrets.token_urlsafe(24)
            self._values[token] = (self._clock() + ttl, value)
            return token

    def get(self, token: str, *, consume: bool = False) -> Any:
        with self._lock:
            self.expire()
            if not isinstance(token, str) or token not in self._values:
                raise problem(
                    "EXPIRED",
                    "This selection expired",
                    "For privacy, temporary selections and revealed secrets expire.",
                    action="Select the item or reveal it again.",
                )
            item = self._values.pop(token) if consume else self._values[token]
            return item[1]

    def discard(self, token: str) -> None:
        with self._lock:
            self._values.pop(token, None)

    def expire(self) -> None:
        with self._lock:
            now = self._clock()
            for key in list(self._values):
                if self._values[key][0] <= now:
                    del self._values[key]

    def clear(self) -> None:
        with self._lock:
            self._values.clear()


class ApplicationService:
    """Used on one worker. Native callbacks only register expiring file selections."""

    def __init__(
        self,
        vault: Vault,
        dialogs: NativeDialogs,
        *,
        preferences_path: Path | None = None,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ):
        self._vault = vault
        self._dialogs = dialogs
        self._clock = clock
        self._preferences_path = (
            preferences_path or vault.file_path.parent / "desktop-preferences.json"
        )
        self._temporary = ExpiringValues(monotonic)
        self._secrets = ExpiringValues(monotonic)
        self._ready: set[str] = set()
        self._revealed: set[str] = set()
        self._waiting: set[str] = set()
        self._item_failures: dict[str, ItemState] = {}
        self._network: dict[str, Any] = {
            "state": "not_checked",
            "checked_at": None,
            "round": None,
        }
        self._preferences = self._load_preferences()

    def _load_preferences(self) -> Preferences:
        try:
            if (
                self._preferences_path.is_symlink()
                or self._preferences_path.stat().st_size > 4096
            ):
                return DEFAULT_PREFERENCES.copy()
            data = json.loads(self._preferences_path.read_text(encoding="utf-8"))
            return self._validate_preferences(data)
        except (OSError, ValueError, TypeError, ApplicationError):
            return DEFAULT_PREFERENCES.copy()

    @staticmethod
    def _validate_preferences(data: Any) -> Preferences:
        allowed: dict[str, tuple[Any, ...]] = {
            "theme": ("system", "dark", "light"),
            "density": ("comfortable", "compact"),
            "sort": ("time", "name", "type", "state"),
            "descending": (True, False),
            "filter": ("all", "locked", "ready", "secrets", "files"),
            "hide_after": (15, 30, 60),
        }
        if not isinstance(data, dict) or set(data) - set(allowed):
            raise ValueError("Invalid preferences")
        result: dict[str, Any] = dict(DEFAULT_PREFERENCES)
        for key, value in data.items():
            if (
                value not in allowed[key]
                or (key == "descending" and not isinstance(value, bool))
                or (key == "hide_after" and type(value) is not int)
            ):
                raise ValueError("Invalid preference")
            result[key] = value
        return cast(Preferences, result)

    def set_preferences(self, preferences: dict[str, Any]) -> dict[str, Any]:
        validated = self._validate_preferences(preferences)
        path = self._preferences_path
        if path.is_symlink():
            raise OSError("Unsafe preference file")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor, name = tempfile.mkstemp(
            prefix=".desktop-preferences-", suffix=".tmp", dir=path.parent
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump(validated, stream)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, path)
        finally:
            Path(name).unlink(missing_ok=True)
        self._preferences = validated
        return dict(validated)

    def settings(self) -> dict[str, Any]:
        return {
            "version": __version__,
            "release_stage": "Alpha · independent audit pending",
            "preferences": dict(self._preferences),
            "vault_path": str(self._vault.file_path),
            "schema": self._vault.SCHEMA,
            "network": dict(self._network),
            "relays": list(DrandClient.RELAYS),
            "chain_hash": DrandClient.CHAIN_HASH,
            "clipboard": "Copies are not automatically cleared. Clipboard history, sync and other applications may retain them.",
            "memory": "Revealed values expire and are cleared on dismissal. Python and webviews cannot guarantee memory erasure.",
        }

    def _present(self, item: dict[str, Any]) -> dict[str, Any]:
        revision = item["revision"]
        state = derive_state(
            item,
            self._clock(),
            verified=revision in self._ready,
            revealed=revision in self._revealed,
            waiting=revision in self._waiting,
        )
        state = self._item_failures.get(revision, state)
        return {
            "id": revision,
            "name": item["name"],
            "type": "file" if item["type"] == "large_file" else "secret",
            "legacy_type": item["type"],
            "state": state.value,
            "unlock_at": float(item["unlock_timestamp"]),
            "target_round": item["target_round"],
            "filename": item["filename"],
            "size": item["file_size"],
            "mode": item["mode"],
            "schema": item["schema"],
            "bundle_version": item["bundle_version"],
            "anchor_round": item["anchor_round"],
            "cached_release": item["has_cached_signature"],
            "verification": "verified_release"
            if revision in self._ready
            else "not_checked",
        }

    def list_items(self) -> dict[str, Any]:
        items = self._vault.inspect_items()
        revisions = {item["revision"] for item in items}
        self._ready.intersection_update(revisions)
        self._revealed.intersection_update(revisions)
        self._waiting.intersection_update(revisions)
        self._item_failures = {
            revision: failure
            for revision, failure in self._item_failures.items()
            if revision in revisions
        }
        return {
            "items": [self._present(item) for item in items],
            "now": self._clock(),
            "network": dict(self._network),
        }

    def _item(self, item_id: str) -> dict[str, Any]:
        if not isinstance(item_id, str) or len(item_id) != 64:
            raise ValueError("Invalid item id")
        for item in self._vault.inspect_items():
            if item["revision"] == item_id:
                return item
        raise problem(
            "STALE_ITEM", "This item changed", "Refresh the list before continuing."
        )

    def get_item(self, item_id: str) -> dict[str, Any]:
        return self._present(self._item(item_id))

    def _remember_failure(self, item_id: str, exc: VaultError) -> None:
        """Keep a failed verification from remaining Ready in the current session."""
        code = safe_problem(exc, "item_operation").code
        if code in {"NETWORK_ERROR", "LOCKED"}:
            self._ready.discard(item_id)
            self._revealed.discard(item_id)
            self._waiting.add(item_id)
            if code == "NETWORK_ERROR":
                self._network = {
                    "state": "unavailable",
                    "checked_at": self._clock(),
                    "round": None,
                }
        elif code in {"INTEGRITY_ERROR", "CORRUPTED", "UNSUPPORTED"}:
            self._item_failures[item_id] = ItemState(code)
            self._ready.discard(item_id)
            self._revealed.discard(item_id)
            self._secrets.clear()

    def check_release(self, item_id: str) -> dict[str, Any]:
        item = self._item(item_id)
        try:
            status = self._vault.check_release(item["name"], fetch=True)
        except VaultError as exc:
            self._remember_failure(item_id, exc)
            raise
        if status["revision"] != item_id:
            raise problem(
                "STALE_ITEM", "The item changed", "Refresh and select it again."
            )
        if status["verification"] == "relay_verified":
            self._network = {
                "state": "reachable",
                "checked_at": self._clock(),
                "round": None,
                "verification": "The requested release signature was verified. Latest-round relay corroboration was not checked.",
            }
        if status["available"]:
            self._ready.add(item_id)
            self._waiting.discard(item_id)
        else:
            self._ready.discard(item_id)
            self._revealed.discard(item_id)
            self._waiting.add(item_id)
        result = self._present(item)
        result["verification"] = status["verification"]
        return result

    def network_status(self) -> dict[str, Any]:
        try:
            data = DrandClient.get_latest_round()
            self._network = {
                "state": "reachable",
                "checked_at": self._clock(),
                "round": data["round"],
                "verification": "Locally verified and corroborated by at least two relays.",
            }
        except DrandError:
            self._network = {
                "state": "unavailable",
                "checked_at": self._clock(),
                "round": None,
                "verification": "Could not obtain two corroborating verified relay views.",
            }
        return dict(self._network)

    def preview_time(self, kind: str, value: str) -> dict[str, Any]:
        now = self._clock()
        if not isinstance(value, str) or len(value) > 64:
            raise ValueError("Invalid time")
        if kind == "duration":
            match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([mhdw])\s*", value.lower())
            if match is None:
                raise problem(
                    "INVALID_TIME",
                    "Use a duration like 10m, 2h or 3d",
                    "Supported units are minutes, hours, days and weeks.",
                )
            duration = (
                float(match[1])
                * {"m": 60, "h": 3600, "d": 86400, "w": 604800}[match[2]]
            )
            requested = now + duration
        elif kind == "exact":
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError("Exact times must carry a timezone")
            requested = parsed.timestamp()
            duration = requested - now
        else:
            raise ValueError("Invalid time kind")
        if not math.isfinite(duration) or not 1 <= duration <= Vault.MAX_DAYS * 86400:
            raise problem(
                "INVALID_TIME",
                "Choose a future time",
                "Use a duration from one second to 1,825 days.",
            )
        # An estimate, not a commitment: Vault selects the actual verified anchor.
        estimate = DrandClient.time_to_round(
            requested + DrandClient._SEALING_MARGIN_SECONDS + DrandClient.PERIOD
        )
        token = self._temporary.put(
            {
                "kind": "time",
                "mode": kind,
                "duration": duration,
                "requested": requested,
            },
            60,
        )
        return {
            "token": token,
            "requested_at": requested,
            "estimated_after": DrandClient.round_to_time(estimate),
            "estimated_round": estimate,
            "expires_in": 60,
            "is_estimate": True,
        }

    def _timing(self, time_token: str) -> tuple[float, float | None]:
        """Return the lock's ``days`` and, for an exact choice, its wall-clock time."""
        value = self._temporary.get(time_token, consume=True)
        if value["kind"] != "time":
            raise ValueError("Invalid selection")
        duration = (
            value["duration"]
            if value["mode"] == "duration"
            else value["requested"] - self._clock()
        )
        if duration <= 0:
            raise problem(
                "INVALID_TIME",
                "That time has passed",
                "Choose a future available-after time.",
            )
        exact = value["requested"] if value["mode"] == "exact" else None
        return duration / 86400, exact

    def create_secret_lock(
        self, name: str, secret: str, time_token: str
    ) -> dict[str, Any]:
        if not isinstance(secret, str) or not secret:
            raise problem(
                "EMPTY_SECRET", "Enter a secret", "The secret cannot be empty."
            )
        try:
            days, unlock_at = self._timing(time_token)
            return self._vault.lock(name, secret, days, unlock_at=unlock_at)
        finally:
            del secret

    def register_file(self, selected: str) -> dict[str, Any]:
        """Host-only; this is deliberately absent from the bridge allowlist."""
        source = Path(selected).expanduser().resolve()
        if not source.is_file():
            raise FileNotFoundError("Selected file not found")
        stat = source.stat()
        token = self._temporary.put(
            {
                "kind": "source",
                "path": source,
                "size": stat.st_size,
                "mtime": stat.st_mtime_ns,
            },
            900,
        )
        return {"token": token, "filename": source.name, "size": stat.st_size}

    def pick_file(self) -> dict[str, Any] | None:
        selected = self._dialogs.choose_file()
        return self.register_file(selected) if selected else None

    def create_file_lock(
        self, name: str, file_token: str, time_token: str
    ) -> dict[str, Any]:
        selected = self._temporary.get(file_token, consume=True)
        if selected["kind"] != "source":
            raise ValueError("Invalid file selection")
        path = selected["path"]
        stat = path.stat()
        if stat.st_size != selected["size"] or stat.st_mtime_ns != selected["mtime"]:
            raise problem(
                "SOURCE_CHANGED",
                "The source file changed",
                "Select it again so the confirmation describes the current file.",
            )
        days, unlock_at = self._timing(time_token)
        return self._vault.lock_large(name, path, path.name, days, unlock_at=unlock_at)

    def reveal_secret(self, item_id: str) -> dict[str, Any]:
        item = self._item(item_id)
        if item["type"] == "large_file":
            raise ValueError("Use file recovery")
        # The renderer gets a capability, not plaintext, until Show or Copy.
        try:
            result = self._vault.reveal(item["name"], expected_revision=item_id)
        except VaultError as exc:
            self._remember_failure(item_id, exc)
            raise
        self._secrets.clear()
        ttl = self._preferences["hide_after"]
        token = self._secrets.put(result["secret"], ttl)
        self._revealed.add(item_id)
        self._ready.add(item_id)
        self._waiting.discard(item_id)
        self._item_failures.pop(item_id, None)
        result.clear()
        return {"token": token, "expires_in": ttl, "item_id": item_id}

    def read_secret(self, token: str) -> dict[str, str]:
        return {"secret": self._secrets.get(token)}

    def forget_secret(self, token: str) -> dict[str, bool]:
        self._secrets.discard(token)
        return {"forgotten": True}

    def recover_file(self, item_id: str) -> dict[str, Any]:
        item = self._item(item_id)
        if item["type"] != "large_file":
            raise ValueError("Not a streaming file")
        destination = self._dialogs.save_file(item["filename"] or "recovered-file")
        if not destination:
            return {"cancelled": True}
        # Revalidate after the native dialog. Vault still owns no-overwrite checks.
        self._item(item_id)
        try:
            self._vault.reveal_to_file(
                item["name"], Path(destination), expected_revision=item_id
            )
        except VaultError as exc:
            self._remember_failure(item_id, exc)
            raise
        self._revealed.add(item_id)
        self._ready.add(item_id)
        self._waiting.discard(item_id)
        self._item_failures.pop(item_id, None)
        return {"cancelled": False, "filename": Path(destination).name}

    def prepare_delete(self, item_id: str) -> dict[str, Any]:
        item = self._item(item_id)
        token = self._temporary.put(
            {"kind": "delete", "name": item["name"], "revision": item_id}, 60
        )
        return {"token": token, "name": item["name"], "item_id": item_id}

    def delete_item(self, token: str, confirmed: bool) -> dict[str, bool]:
        if confirmed is not True:
            raise problem(
                "CONFIRMATION_REQUIRED",
                "Confirm deletion first",
                "Select Delete in the named confirmation dialog.",
            )
        selection = self._temporary.get(token, consume=True)
        if selection["kind"] != "delete":
            raise ValueError("Invalid deletion confirmation")
        deleted = self._vault.delete_lock(
            selection["name"], expected_revision=selection["revision"]
        )
        self._secrets.clear()
        return {"deleted": deleted}

    def expire(self) -> None:
        self._temporary.expire()
        self._secrets.expire()

    def close(self) -> None:
        self._temporary.clear()
        self._secrets.clear()
