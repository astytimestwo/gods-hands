"""Command-line interface for the God's Hands vault."""

from __future__ import annotations

import argparse
import getpass
import math
import sys
import warnings
from collections.abc import Sequence
from pathlib import Path
from typing import Any, TextIO

from .vault_logic import Vault, VaultError, VaultLockedError, VaultOfflineError

vault: Vault | None = None
_MAX_STDIN_BYTES = Vault.MAX_SECRET_BYTES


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


def cmd_list(_args: argparse.Namespace) -> int:
    try:
        locks = _get_vault().get_all_locks()
    except VaultError as exc:
        _safe_print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if not locks:
        _safe_print("God's Hands is empty. No active time-locks.")
        return 0

    _safe_print(f"\nGod's Hands - {len(locks)} time-locked entries")
    _safe_print("=" * 78)
    _safe_print(
        f"{'TYPE':<12} | {'NAME':<24} | {'MODE':<8} | {'ROUND':<11} | {'STATUS':>10}"
    )
    _safe_print("-" * 78)
    for lock in locks:
        name = lock["name"]
        mode = (
            "SOFT"
            if lock.get("mode") == "simple"
            else lock.get("mode", "legacy").upper()
        )
        round_text = f"#{lock['target_round']}" if lock.get("target_round") else "LOCAL"
        _safe_print(
            f"{lock['type'].upper():<12} | {name:<24} | {mode:<8} | "
            f"{round_text:<11} | {format_time(lock['time_remaining']):>10}"
        )
    _safe_print("=" * 78 + "\n")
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
    secret = sys.stdin.read(_MAX_STDIN_BYTES + 2)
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
                f"#{result['target_round']}."
            )
        else:
            _safe_print(f"SUCCESS: created soft lock {result['name']!r}.")
        return 0
    except VaultOfflineError as exc:
        _safe_print(f"OFFLINE: {exc}", file=sys.stderr)
        return 4
    except (VaultError, ValueError, OSError) as exc:
        _safe_print(f"ERROR: {exc}", file=sys.stderr)
    return 1


def cmd_lock_file(args: argparse.Namespace) -> int:
    source = Path(args.path).expanduser()
    try:
        result = _get_vault().lock_large(
            args.name,
            source,
            source.name,
            args.minutes / (24 * 60),
        )
        if result["mode"] == "tlock":
            _safe_print(
                f"SUCCESS: sealed {source.name!r} as {result['name']!r} to "
                f"verified quicknet round #{result['target_round']}."
            )
        else:
            _safe_print(f"SUCCESS: created soft file lock {result['name']!r}.")
        return 0
    except VaultOfflineError as exc:
        _safe_print(f"OFFLINE: {exc}", file=sys.stderr)
        return 4
    except (VaultError, ValueError, OSError) as exc:
        _safe_print(f"ERROR: {exc}", file=sys.stderr)
    return 1


def _default_output(filename: str) -> Path:
    downloads = (Path.home() / "Downloads").resolve()
    downloads.mkdir(parents=True, exist_ok=True)
    safe_name = Path(filename).name or "revealed_file"
    candidate = downloads / safe_name
    counter = 1
    while candidate.exists():
        candidate = (
            downloads / f"{Path(safe_name).stem} ({counter}){Path(safe_name).suffix}"
        )
        counter += 1
    return candidate


def cmd_unlock(args: argparse.Namespace) -> int:
    try:
        selected = next(
            (
                entry
                for entry in _get_vault().get_all_locks()
                if entry["name"] == args.name
            ),
            None,
        )
        if selected is None:
            raise FileNotFoundError(f"Entry {args.name!r} not found.")
        if selected["type"] == "large_file":
            output = (
                Path(args.output).expanduser().resolve()
                if args.output
                else _default_output(selected.get("filename") or "revealed_file")
            )
            _get_vault().reveal_to_file(args.name, output)
            _safe_print(f"SUCCESS: decrypted file to {output}")
        else:
            if args.output:
                raise ValueError("--output is only valid for large-file entries.")
            result = _get_vault().reveal(args.name)
            _safe_print(result["secret"])
        return 0
    except VaultLockedError as exc:
        round_text = f"; target round #{exc.target_round}" if exc.target_round else ""
        _safe_print(
            f"LOCKED: {exc}{round_text}; remaining {format_time(exc.seconds_remaining)}",
            file=sys.stderr,
        )
        return 3
    except VaultOfflineError as exc:
        _safe_print(f"OFFLINE: {exc}", file=sys.stderr)
        return 4
    except (FileNotFoundError, VaultError, ValueError, OSError) as exc:
        _safe_print(f"ERROR: {exc}", file=sys.stderr)
    return 1


def cmd_delete(args: argparse.Namespace) -> int:
    try:
        if not _get_vault().delete_lock(args.name):
            raise FileNotFoundError(f"Entry {args.name!r} not found.")
        _safe_print(f"SUCCESS: removed entry {args.name!r} and its encrypted payload.")
        return 0
    except (FileNotFoundError, VaultError, ValueError, OSError) as exc:
        _safe_print(f"ERROR: {exc}", file=sys.stderr)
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
    subparsers = parser.add_subparsers(dest="command", required=True)

    list_parser = subparsers.add_parser("list", help="List vault entries")
    list_parser.set_defaults(handler=cmd_list)

    lock_parser = subparsers.add_parser(
        "lock", help="Lock text read from a hidden prompt"
    )
    lock_parser.add_argument("name", help="Name/alias for the entry")
    lock_parser.add_argument(
        "minutes", type=float, help="Positive lock duration in minutes"
    )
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
    file_parser.add_argument(
        "minutes", type=float, help="Positive lock duration in minutes"
    )
    file_parser.set_defaults(handler=cmd_lock_file)

    unlock_parser = subparsers.add_parser("unlock", help="Reveal a released entry")
    unlock_parser.add_argument("name", help="Name of the entry")
    unlock_parser.add_argument(
        "--output",
        metavar="PATH",
        help="Destination for a large-file entry (never overwritten)",
    )
    unlock_parser.set_defaults(handler=cmd_unlock)

    delete_parser = subparsers.add_parser(
        "delete", help="Remove an entry and encrypted payload"
    )
    delete_parser.add_argument("name", help="Name of the entry")
    delete_parser.set_defaults(handler=cmd_delete)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    global vault
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        vault = Vault(file_path=args.vault) if args.vault else Vault()
        return int(args.handler(args))
    except (VaultError, OSError, ValueError) as exc:
        _safe_print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        _safe_print("Cancelled.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
