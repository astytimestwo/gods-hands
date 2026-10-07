"""Serializable desktop contracts. No cryptographic implementation lives here."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Literal, TypedDict


class ItemState(str, Enum):
    LOCKED = "LOCKED"
    AVAILABLE_SOON = "AVAILABLE_SOON"
    TIME_REACHED = "TIME_REACHED"
    WAITING_FOR_RELEASE = "WAITING_FOR_RELEASE"
    READY = "READY"
    REVEALING = "REVEALING"
    REVEALED = "REVEALED"
    NETWORK_ERROR = "NETWORK_ERROR"
    INTEGRITY_ERROR = "INTEGRITY_ERROR"
    CORRUPTED = "CORRUPTED"
    UNSUPPORTED = "UNSUPPORTED"


class Preferences(TypedDict):
    theme: Literal["system", "dark", "light"]
    density: Literal["comfortable", "compact"]
    sort: Literal["time", "name", "type", "state"]
    descending: bool
    filter: Literal["all", "locked", "ready", "secrets", "files"]
    hide_after: Literal[15, 30, 60]


DEFAULT_PREFERENCES: Preferences = {
    "theme": "system",
    "density": "comfortable",
    "sort": "time",
    "descending": False,
    "filter": "all",
    "hide_after": 30,
}


@dataclass(frozen=True)
class Problem:
    code: str
    title: str
    message: str
    safety: str
    action: str
    diagnostic: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ApplicationError(Exception):
    """An explicitly safe, user-facing service failure."""

    def __init__(self, problem: Problem):
        super().__init__(problem.code)
        self.problem = problem


def derive_state(
    item: dict[str, Any],
    now: float,
    *,
    verified: bool = False,
    revealed: bool = False,
    waiting: bool = False,
) -> ItemState:
    """Time may reach zero, but only Python verification establishes Ready."""
    if item.get("bundle_version") == "tlock-v1":
        return ItemState.UNSUPPORTED
    if item.get("payload_missing"):
        return ItemState.CORRUPTED
    if revealed:
        return ItemState.REVEALED
    if verified:
        return ItemState.READY
    remaining = float(item["unlock_timestamp"]) - now
    if remaining > 0:
        return ItemState.AVAILABLE_SOON if remaining <= 300 else ItemState.LOCKED
    if item.get("mode") == "simple":
        return ItemState.READY
    return ItemState.WAITING_FOR_RELEASE if waiting else ItemState.TIME_REACHED
