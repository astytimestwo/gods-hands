"""Command-line interface for the God's Hands vault."""

from __future__ import annotations

import argparse
import getpass
import math
import re
import signal
import sys
import unicodedata
import warnings
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, TextIO

from .vault_logic import (
    Vault,
    VaultError,
    VaultIntegrityError,
    VaultLockedError,
    VaultOfflineError,
)

vault: Vault | None = None
_MAX_STDIN_BYTES = Vault.MAX_SECRET_BYTES
_WIPE_CAVEAT = (
    "best effort: SSDs, copy-on-write filesystems, snapshots, backups "
    "and sync clients may keep earlier copies"
)
_MINUTES_PER_UNIT = {"m": 1, "h": 60, "d": 24 * 60, "w": 7 * 24 * 60}
_DURATION_HELP = "Lock duration: minutes, or a number with m, h, d or w (90, 2h, 3d)"
_BIDI_CONTROLS = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e")


def _get_vault() -> Vault:
    global vault
    if vault is None:
        vault = Vault()
    return vault


def _safe_print(*values: object, file: TextIO | None = None, **kwargs: Any) -> None:
    """Print without turning a completed vault operation into an encoding failure."""
    if file is None:
        file = sys.stdout
    try:
        print(*values, file=file, **kwargs)
    except UnicodeEncodeError:
        text = " ".join(str(value) for value in values)
        encoding = getattr(file, "encoding", None) or "utf-8"
        escaped = text.encode(encoding, errors="backslashreplace").decode(encoding)
        print(escaped, file=file, **kwargs)


def _report_error(exc: BaseException) -> None:
    _safe_print(f"ERROR: {exc}", file=sys.stderr)
    if isinstance(exc, VaultIntegrityError):
        _safe_print(
            "If you moved this vault from another computer, or this computer's "
            "hardware identity changed, rerun with --allow-device-migration to "
            "re-sign it here.",
            file=sys.stderr,
        )


def format_time(seconds: float) -> str:
    if seconds <= 0:
        return "DUE"
    days = math.floor(seconds / 86_400)
    hours = math.floor((seconds % 86_400) / 3_600)
    minutes = math.floor((seconds % 3_600) / 60)
    secs = math.floor(seconds % 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if minutes:
        parts.append(f"{minutes}m")
    if not parts or (days == 0 and hours == 0 and minutes < 5):
        parts.append(f"{secs}s")
    return " ".join(parts)


def _format_date(timestamp: Any) -> str:
    """Local date and time, or ``-`` when it is unknown or unrepresentable."""
    try:
        return datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M")
    except (OSError, OverflowError, TypeError, ValueError):
        return "-"


def _display_name(name: str) -> str:
    """Escape characters that could move the cursor or reorder terminal text."""
    return "".join(
        character.encode("unicode_escape").decode("ascii")
        if unicodedata.category(character) == "Cc"
        or character in _BIDI_CONTROLS
        or "\u2066" <= character <= "\u2069"
        else character
        for character in name
    )


def _duration_minutes(text: str) -> float:
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([mhdw])\s*", text, re.IGNORECASE)
    if match:
        return float(match[1]) * _MINUTES_PER_UNIT[match[2].lower()]
    try:
        return float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"{text!r} is not a duration; use minutes or a number with m, h, d or w"
        ) from None


@contextmanager
def _clean_up_when_terminated() -> Iterator[None]:
    """Turn a termination request into a normal exit, so partial files go away.

    The default action ends the process at once and could leave decrypted data in
    a temporary file. Signals the caller chose to ignore (``nohup``) stay ignored.
    """

    def stop(number: int, _frame: Any) -> None:
        raise SystemExit(128 + number)

    previous = []
    for name in ("SIGTERM", "SIGHUP"):
        number = getattr(signal, name, None)
        try:
            if number is not None and signal.getsignal(number) == signal.SIG_DFL:
                signal.signal(number, stop)
                previous.append(number)
        except ValueError:  # handlers can only be set from the main thread
            break
    try:
        yield
    finally:
        for number in previous:
            signal.signal(number, signal.SIG_DFL)


def cmd_list(_args: argparse.Namespace) -> int:
    try:
        current = _get_vault()
        locks = current.get_all_locks()
    except VaultError as exc:
        _report_error(exc)
        return 1
    if not locks:
        path = getattr(current, "file_path", None)
        if path is not None and not path.exists():
            _safe_print(f"No vault file exists yet at {path}", file=sys.stderr)
        _safe_print("God's Hands is empty. No active time-locks.")
        return 0

    _safe_print(f"\nGod's Hands - {len(locks)} time-locked entries")
    header = (
        f"{'TYPE':<12} | {'NAME':<24} | {'MODE':<8} | {'ROUND':<11} | "
        f"{'OPENS AFTER':<16} | {'STATUS':>10}"
    )
    _safe_print("=" * len(header))
    _safe_print(header)
    _safe_print("-" * len(header))
    for lock in locks:
        name = _display_name(lock["name"])
        mode = (
            "SOFT"
            if lock.get("mode") == "simple"
            else lock.get("mode", "legacy").upper()
        )
        round_text = f"#{lock['target_round']}" if lock.get("target_round") else "LOCAL"
        _safe_print(
            f"{lock['type'].upper():<12} | {name:<24} | {mode:<8} | "
            f"{round_text:<11} | {_format_date(lock.get('unlock_timestamp')):<16} | "
            f"{format_time(lock['time_remaining']):>10}"
        )
    _safe_print("=" * len(header) + "\n")
    return 0


def _read_secret(use_stdin: bool) -> str:
    if not use_stdin:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                return getpass.getpass("Enter secret text to lock (hidden): ")
            except getpass.GetPassWarning as exc:
                raise ValueError(
                    "Hidden input is unavailable; use --stdin from a trusted producer."
                ) from exc
    # One character more than the limit plus CRLF, so nothing is cut unnoticed.
    secret = sys.stdin.read(_MAX_STDIN_BYTES + 3)
    if len(secret.encode("utf-8")) > _MAX_STDIN_BYTES + 2:
        raise ValueError("Secret exceeds the supported size limit.")
    if secret.endswith("\r\n"):
        secret = secret[:-2]
    elif secret.endswith("\n"):
        secret = secret[:-1]
    return secret


def cmd_lock(args: argparse.Namespace) -> int:
    try:
        secret = _read_secret(args.stdin)
        if not secret:
            raise ValueError("Secret text cannot be empty.")
        result = _get_vault().lock(
            args.name,
            secret,
            args.minutes / (24 * 60),
        )
        if result["mode"] == "tlock":
            _safe_print(
                f"SUCCESS: sealed {result['name']!r} to verified quicknet round "
                f"#{result['target_round']}. "
                f"Opens after {_format_date(result['unlock_timestamp'])}."
            )
        else:
            _safe_print(f"SUCCESS: created soft lock {result['name']!r}.")
        return 0
    except VaultOfflineError as exc:
        _safe_print(f"OFFLINE: {exc}", file=sys.stderr)
        return 4
    except (VaultError, ValueError, OSError) as exc:
        _report_error(exc)
    return 1


def cmd_lock_file(args: argparse.Namespace) -> int:
    source = Path(args.path).expanduser()
    shred = getattr(args, "shred", False)
    if shred and not getattr(args, "yes", False) and sys.stdin.isatty():
        prompt = (
            f"After locking, {source.name!r} will be overwritten and deleted "
            f"({_WIPE_CAVEAT}). Proceed? [y/N]: "
        )
        try:
            confirm = input(prompt).strip().lower()
        except (EOFError, KeyboardInterrupt):
            _safe_print("\nLocking cancelled.", file=sys.stderr)
            return 1
        if confirm not in ("y", "yes"):
            _safe_print("Locking cancelled.")
            return 0
    try:
        result = _get_vault().lock_large(
            args.name,
            source,
            source.name,
            args.minutes / (24 * 60),
            wipe_source=shred,
        )
        shred_msg = " and wiped the source file" if shred else ""
        if result["mode"] == "tlock":
            _safe_print(
                f"SUCCESS: sealed {source.name!r} as {result['name']!r} to "
                f"verified quicknet round #{result['target_round']}{shred_msg}. "
                f"Opens after {_format_date(result['unlock_timestamp'])}."
            )
        else:
            _safe_print(
                f"SUCCESS: created soft file lock {result['name']!r}{shred_msg}."
            )
        return 0
    except VaultOfflineError as exc:
        _safe_print(f"OFFLINE: {exc}", file=sys.stderr)
        return 4
    except (VaultError, ValueError, OSError) as exc:
        _report_error(exc)
    return 1


def _free_output(folder: Path, filename: str) -> Path:
    """An unused path in ``folder``, numbered when the name is already taken."""
    safe_name = Path(filename).name or "revealed_file"
    candidate = folder / safe_name
    counter = 1
    while candidate.exists() or candidate.is_symlink():
        candidate = (
            folder / f"{Path(safe_name).stem} ({counter}){Path(safe_name).suffix}"
        )
        counter += 1
    return candidate


def _output_path(requested: str | None, filename: str) -> Path:
    if requested:
        path = Path(requested).expanduser().resolve()
        return _free_output(path, filename) if path.is_dir() else path
    downloads = (Path.home() / "Downloads").resolve()
    downloads.mkdir(parents=True, exist_ok=True)
    return _free_output(downloads, filename)


def cmd_unlock(args: argparse.Namespace) -> int:
    name = args.name.strip()  # names are stored trimmed
    try:
        selected = next(
            (entry for entry in _get_vault().get_all_locks() if entry["name"] == name),
            None,
        )
        if selected is None:
            raise FileNotFoundError(f"Entry {args.name!r} not found.")
        if selected["type"] == "large_file":
            output = _output_path(
                args.output, selected.get("filename") or "revealed_file"
            )
            _get_vault().reveal_to_file(name, output)
            _safe_print(f"SUCCESS: decrypted file to {output}")
        else:
            if args.output:
                raise ValueError("--output is only valid for large-file entries.")
            result = _get_vault().reveal(name)
            _safe_print(result["secret"])
        return 0
    except VaultLockedError as exc:
        round_text = f"; target round #{exc.target_round}" if exc.target_round else ""
        _safe_print(
            f"LOCKED: {str(exc).rstrip('.')}{round_text}; remaining {format_time(exc.seconds_remaining)}",
            file=sys.stderr,
        )
        return 3
    except VaultOfflineError as exc:
        _safe_print(f"OFFLINE: {exc}", file=sys.stderr)
        return 4
    except (FileNotFoundError, VaultError, ValueError, OSError) as exc:
        _report_error(exc)
    return 1


def cmd_delete(args: argparse.Namespace) -> int:
    try:
        confirmed = getattr(args, "yes", False)
        if not confirmed and sys.stdin.isatty():
            prompt = f"Are you sure you want to permanently delete entry {args.name!r} and any encrypted payload? [y/N]: "
            try:
                confirm = input(prompt).strip().lower()
            except (EOFError, KeyboardInterrupt):
                _safe_print("\nDeletion cancelled.", file=sys.stderr)
                return 1
            if confirm not in ("y", "yes"):
                _safe_print("Deletion cancelled.")
                return 0
        if not _get_vault().delete_lock(args.name):
            raise FileNotFoundError(f"Entry {args.name!r} not found.")
        _safe_print(f"SUCCESS: removed entry {args.name!r} and its encrypted payload.")
        return 0
    except (FileNotFoundError, VaultError, ValueError, OSError) as exc:
        _report_error(exc)
        return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gods-hands",
        description="God's Hands - drand-backed time-locked text and files",
    )
    from . import __version__

    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    parser.add_argument(
        "--vault",
        metavar="PATH",
        help="Use a specific vault file instead of the per-user default.",
    )
    parser.add_argument(
        "--allow-device-migration",
        action="store_true",
        help=(
            "Re-sign a vault whose device binding does not verify on this computer "
            "(after moving it here or a hardware identity change), then run the command."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    list_parser = subparsers.add_parser("list", help="List vault entries")
    list_parser.set_defaults(handler=cmd_list)

    lock_parser = subparsers.add_parser(
        "lock", help="Lock text read from a hidden prompt"
    )
    lock_parser.add_argument("name", help="Name/alias for the entry")
    lock_parser.add_argument("minutes", type=_duration_minutes, help=_DURATION_HELP)
    lock_parser.add_argument(
        "--stdin",
        action="store_true",
        help="Read plaintext from standard input instead of prompting (for automation).",
    )
    lock_parser.set_defaults(handler=cmd_lock)

    file_parser = subparsers.add_parser(
        "lock-file", help="Lock a file with streaming encryption"
    )
    file_parser.add_argument("name", help="Name/alias for the entry")
    file_parser.add_argument("path", help="Path to the source file")
    file_parser.add_argument("minutes", type=_duration_minutes, help=_DURATION_HELP)
    file_parser.add_argument(
        "--shred",
        "--wipe-source",
        dest="shred",
        action="store_true",
        help=f"After the lock commits, overwrite and delete the source file ({_WIPE_CAVEAT}).",
    )
    file_parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Skip the --shred confirmation prompt.",
    )
    file_parser.set_defaults(handler=cmd_lock_file)

    unlock_parser = subparsers.add_parser("unlock", help="Reveal a released entry")
    unlock_parser.add_argument("name", help="Name of the entry")
    unlock_parser.add_argument(
        "--output",
        metavar="PATH",
        help="Destination file or folder for a large-file entry (never overwritten)",
    )
    unlock_parser.set_defaults(handler=cmd_unlock)

    delete_parser = subparsers.add_parser(
        "delete", help="Remove an entry and encrypted payload"
    )
    delete_parser.add_argument("name", help="Name of the entry")
    delete_parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Confirm deletion without interactive prompt.",
    )
    delete_parser.add_argument(
        "-f",
        "--force",
        action="store_true",
        dest="yes",
        help="Alias for --yes.",
    )
    delete_parser.set_defaults(handler=cmd_delete)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    global vault
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        with _clean_up_when_terminated():
            vault = Vault() if args.vault is None else Vault(file_path=args.vault)
            if args.allow_device_migration and vault.rebind_device():
                _safe_print(
                    "NOTICE: re-signed the vault for this computer; its previous "
                    "device binding could not be verified.",
                    file=sys.stderr,
                )
            return int(args.handler(args))
    except (VaultError, OSError, ValueError) as exc:
        _report_error(exc)
        return 1
    except (KeyboardInterrupt, EOFError):
        _safe_print("Cancelled.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
