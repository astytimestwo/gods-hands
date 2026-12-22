"""Bounded, asynchronous native bridge. Never expose ApplicationService itself."""

from __future__ import annotations

import secrets
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from .gui_service import ApplicationService, problem, safe_problem

# An explicit field allowlist, not getattr on a renderer-controlled method name.
OPERATIONS = {
    "list_items": (),
    "get_item": ("item_id",),
    "settings": (),
    "set_preferences": ("preferences",),
    "network_status": (),
    "preview_time": ("kind", "value"),
    "pick_file": (),
    "create_secret_lock": ("name", "secret", "time_token"),
    "create_file_lock": ("name", "file_token", "time_token"),
    "check_release": ("item_id",),
    "reveal_secret": ("item_id",),
    "read_secret": ("token",),
    "recover_file": ("item_id",),
    "prepare_delete": ("item_id",),
    "delete_item": ("token", "confirmed"),
}


# How long a finished result waits to be collected. Webviews slow timers down to
# about one a minute while minimised; plaintext is dropped sooner regardless.
RESULT_SECONDS = 300
SECRET_RESULT_SECONDS = 60


@dataclass
class _Job:
    future: Future[dict[str, Any]]
    keep_seconds: float
    seen_done_at: float | None = None


class DesktopBridge:
    """Only submit, poll and forget_secret are exposed to the webview."""

    def __init__(self, service: ApplicationService):
        self._service = service
        self._lock = threading.RLock()
        self._pool = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="vault-desktop"
        )
        self._jobs: dict[str, _Job] = {}
        self._closed = False
        self._trusted = True
        self._stop = threading.Event()
        self._reaper = threading.Thread(
            target=self._reap, daemon=True, name="vault-expiry"
        )
        self._reaper.start()

    @staticmethod
    def _error(exc: Exception, operation: str) -> dict[str, Any]:
        return {"ok": False, "error": safe_problem(exc, operation).to_dict()}

    def _guard(self) -> None:
        if self._closed or not self._trusted:
            raise problem(
                "BRIDGE_UNAVAILABLE",
                "The desktop connection is unavailable",
                "Close and reopen the application. No action was authorized from this page.",
            )

    def submit(
        self, operation: Any = None, payload: Any = None, *_extra: Any
    ) -> dict[str, Any]:
        """Return immediately. Heavy work and native dialogs run off the UI thread."""
        try:
            with self._lock:
                self._guard()
                if (
                    _extra
                    or not isinstance(operation, str)
                    or operation not in OPERATIONS
                ):
                    raise ValueError("Unknown operation")
                if not isinstance(payload, dict) or set(payload) != set(
                    OPERATIONS[operation]
                ):
                    raise ValueError("Unexpected request fields")
                if self._jobs:
                    raise problem(
                        "BUSY",
                        "Another operation is still running",
                        "Wait for it to finish before starting another action.",
                    )
                # A renderer cannot enqueue an unbounded amount of plaintext.
                for key, value in payload.items():
                    if key == "secret":
                        if (
                            not isinstance(value, str)
                            or len(value.encode("utf-8"))
                            > self._service._vault.MAX_SECRET_BYTES
                        ):
                            raise ValueError("Invalid secret")
                    elif key not in {"preferences", "confirmed"} and (
                        not isinstance(value, str) or len(value) > 512
                    ):
                        raise ValueError("Invalid request value")
                request = dict(payload)
                # Do not retain caller-owned secret dictionaries in the job table.
                job_id = secrets.token_urlsafe(24)
                future = self._pool.submit(self._execute, operation, request)
                self._jobs[job_id] = _Job(
                    future,
                    SECRET_RESULT_SECONDS
                    if operation == "read_secret"
                    else RESULT_SECONDS,
                )
                return {"ok": True, "job_id": job_id}
        except Exception as exc:  # noqa: BLE001 - sanitize native RPC boundary
            return self._error(exc, "submit")

    def _execute(self, operation: str, request: dict[str, Any]) -> dict[str, Any]:
        try:
            self._guard()
            # operation has been checked against the exact finite allowlist.
            handler = getattr(self._service, operation)
            result = handler(**request)
            if self._closed or not self._trusted:
                self._service.close()
                raise problem(
                    "BRIDGE_UNAVAILABLE",
                    "The window was closed",
                    "Reopen the application and refresh the vault.",
                )
            return {"ok": True, "data": result}
        except Exception as exc:  # noqa: BLE001 - sanitize worker failures
            return self._error(exc, operation)
        finally:
            request.clear()

    def poll(self, job_id: Any = None, *_extra: Any) -> dict[str, Any]:
        try:
            with self._lock:
                self._guard()
                if _extra or not isinstance(job_id, str):
                    raise ValueError("Invalid operation handle")
                if job_id not in self._jobs:
                    raise problem(
                        "RESULT_EXPIRED",
                        "The result was not collected in time",
                        "The operation ended, but this window missed its result.",
                        safety="It may have succeeded. Source files were not changed.",
                        action="Refresh the vault to see what was saved before retrying.",
                    )
                future = self._jobs[job_id].future
                if not future.done():
                    return {"ok": True, "pending": True}
                # Results are consumed once, including short-lived plaintext reads.
                self._jobs.pop(job_id)
                return future.result()
        except Exception as exc:  # noqa: BLE001 - sanitize native RPC boundary
            return self._error(exc, "poll")

    def forget_secret(self, token: Any = None, *_extra: Any) -> dict[str, Any]:
        """Privacy cleanup is immediate even during a slow network/file operation."""
        try:
            self._guard()
            if _extra or not isinstance(token, str) or len(token) > 128:
                raise ValueError("Invalid reveal handle")
            return {"ok": True, "data": self._service.forget_secret(token)}
        except Exception as exc:  # noqa: BLE001 - sanitize native RPC boundary
            return self._error(exc, "forget_secret")

    def _reap(self) -> None:
        while not self._stop.wait(1):
            self._service.expire()
            self._discard_uncollected(time.monotonic())

    def _discard_uncollected(self, now: float) -> None:
        """Count from completion: a slow operation must not lose its result."""
        with self._lock:
            for job_id, job in list(self._jobs.items()):
                if not job.future.done():
                    continue
                if job.seen_done_at is None:
                    job.seen_done_at = now
                elif now - job.seen_done_at > job.keep_seconds:
                    del self._jobs[job_id]

    def _busy(self) -> bool:
        with self._lock:
            return any(not job.future.done() for job in self._jobs.values())

    def _revoke(self) -> None:
        self._trusted = False
        self._service.close()

    def _close(self) -> None:
        self._closed = True
        self._stop.set()
        self._pool.shutdown(wait=False, cancel_futures=True)
        self._service.close()
        with self._lock:
            self._jobs.clear()
