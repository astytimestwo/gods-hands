"""Validated multi-relay client for the drand quicknet production chain."""

from __future__ import annotations

import hashlib
import json
import logging
import math
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any
from urllib.parse import urlsplit

import requests

from .drand_constants import (
    CHAIN_HASH,
    GENESIS_TIME,
    MAX_ROUND,
    PERIOD,
    PUBLIC_KEY_HEX,
    SCHEME_ID,
)
from .tlock_engine import TLockEngine, TLockError

logger = logging.getLogger(__name__)


class DrandError(Exception):
    """Base error for quicknet input, protocol, or transport failures."""


class DrandOfflineError(DrandError):
    """No relay supplied the requested, cryptographically valid beacon."""


class DrandProtocolError(DrandError):
    """A relay returned malformed or cryptographically invalid data."""


class DrandClient:
    """Fetch and verify quicknet beacons against pinned chain parameters."""

    CHAIN_HASH = CHAIN_HASH
    PUBLIC_KEY_HEX = PUBLIC_KEY_HEX
    GENESIS_TIME = GENESIS_TIME
    PERIOD = PERIOD
    SCHEME_ID = SCHEME_ID

    RELAYS = (
        "https://api.drand.sh",
        "https://drand.cloudflare.com",
        "https://api2.drand.sh",
        "https://api3.drand.sh",
    )
    _TIMEOUT = 5
    _LATEST_QUORUM = 2
    _MAX_LATEST_LAG_ROUNDS = 2
    _SEALING_MARGIN_SECONDS = 30.0
    MAX_RESPONSE_BYTES = 16 * 1024

    @staticmethod
    def _validate_round_number(round_number: Any) -> int:
        if (
            isinstance(round_number, bool)
            or not isinstance(round_number, int)
            or not 1 <= round_number <= MAX_ROUND
        ):
            raise ValueError(f"Round number must be an integer from 1 to {MAX_ROUND}.")
        return round_number

    @classmethod
    def time_to_round(cls, timestamp: float) -> int:
        """Return the first quicknet round published at or after ``timestamp``."""
        if (
            isinstance(timestamp, bool)
            or not isinstance(timestamp, (int, float))
            or not math.isfinite(timestamp)
        ):
            raise ValueError("Timestamp must be a finite number.")
        if timestamp <= cls.GENESIS_TIME:
            return 1
        round_number = math.ceil((timestamp - cls.GENESIS_TIME) / cls.PERIOD) + 1
        return cls._validate_round_number(round_number)

    @classmethod
    def round_to_time(cls, round_number: int) -> float:
        """Convert a positive quicknet round to its scheduled Unix timestamp."""
        round_number = cls._validate_round_number(round_number)
        return float(cls.GENESIS_TIME + ((round_number - 1) * cls.PERIOD))

    @classmethod
    def _request_one(
        cls, relay: str, path: str, timeout: int
    ) -> tuple[str, dict[str, Any] | None, str | None]:
        """Return ``(status, data, detail)`` without allowing relay errors to escape."""
        url = f"{relay.rstrip('/')}/{cls.CHAIN_HASH}/{path.lstrip('/')}"
        parsed = urlsplit(url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
        ):
            return "error", None, "relay must use HTTPS without credentials"
        response = None
        try:
            response = requests.get(
                url,
                timeout=(min(timeout, 3.0), timeout),
                allow_redirects=False,
                stream=True,
            )
            if 300 <= response.status_code < 400:
                return "error", None, "relay redirects are refused"
            if response.status_code == 404:
                return "not_found", None, None
            response.raise_for_status()
            body = bytearray()
            started = time.monotonic()
            for chunk in response.iter_content(chunk_size=1024):
                body.extend(chunk)
                if len(body) > cls.MAX_RESPONSE_BYTES:
                    return "error", None, "relay response exceeds size limit"
                if time.monotonic() - started > timeout:
                    return "error", None, "relay response exceeded time budget"
            data = json.loads(body)
            if not isinstance(data, dict):
                return "error", None, "response root is not a JSON object"
            return "ok", data, None
        except Exception as exc:  # noqa: BLE001 - untrusted relay boundary
            return "error", None, f"{type(exc).__name__}: {exc}"
        finally:
            if response is not None:
                response.close()

    @classmethod
    def _query_relays(
        cls, path: str, timeout: int
    ) -> list[tuple[str, str, dict[str, Any] | None, str | None]]:
        """Query all mirrors concurrently so a stale first relay cannot dominate."""
        results: list[tuple[str, str, dict[str, Any] | None, str | None]] = []
        with ThreadPoolExecutor(max_workers=len(cls.RELAYS)) as pool:
            future_to_relay = {
                pool.submit(cls._request_one, relay, path, timeout): relay
                for relay in cls.RELAYS
            }
            for future in as_completed(future_to_relay):
                relay = future_to_relay[future]
                try:
                    status, data, detail = future.result()
                except Exception as exc:  # noqa: BLE001 - worker boundary
                    status, data, detail = "error", None, f"{type(exc).__name__}: {exc}"
                results.append((relay, status, data, detail))
        return results

    @classmethod
    def _validate_payload_shape(
        cls, data: dict[str, Any], expected_round: int | None = None
    ) -> tuple[int, bytes]:
        if not isinstance(data, dict) or set(data) != {
            "round",
            "signature",
            "randomness",
        }:
            raise DrandProtocolError("Beacon has unexpected or missing fields.")
        round_number = data.get("round")
        if isinstance(round_number, bool) or not isinstance(round_number, int):
            raise DrandProtocolError("Beacon 'round' must be an integer.")
        try:
            cls._validate_round_number(round_number)
        except ValueError as exc:
            raise DrandProtocolError(str(exc)) from exc
        if expected_round is not None and round_number != expected_round:
            raise DrandProtocolError(
                f"Relay returned round #{round_number}, expected #{expected_round}."
            )

        signature_hex = data.get("signature")
        if not isinstance(signature_hex, str) or len(signature_hex) != 96:
            raise DrandProtocolError(
                "Beacon signature must be exactly 48 bytes of hex."
            )
        try:
            signature = bytes.fromhex(signature_hex)
        except ValueError as exc:
            raise DrandProtocolError("Beacon signature is not hexadecimal.") from exc
        if len(signature) != 48:
            raise DrandProtocolError("Beacon signature must decode to 48 bytes.")

        randomness = data.get("randomness")
        if not isinstance(randomness, str) or len(randomness) != 64:
            raise DrandProtocolError(
                "Beacon randomness must be exactly 32 bytes of hex."
            )
        try:
            randomness_bytes = bytes.fromhex(randomness)
        except ValueError as exc:
            raise DrandProtocolError("Beacon randomness is not hexadecimal.") from exc
        if len(randomness_bytes) != 32:
            raise DrandProtocolError("Beacon randomness must decode to 32 bytes.")
        if not hashlib.sha256(signature).digest() == randomness_bytes:
            raise DrandProtocolError("Beacon randomness is not SHA-256(signature).")
        return round_number, signature

    @classmethod
    def _select_verified(
        cls,
        results: list[tuple[str, str, dict[str, Any] | None, str | None]],
        expected_round: int | None = None,
    ) -> dict[str, Any] | None:
        verified = cls._verified_candidates(results, expected_round=expected_round)
        return verified[0][2] if verified else None

    @classmethod
    def _verified_candidates(
        cls,
        results: list[tuple[str, str, dict[str, Any] | None, str | None]],
        expected_round: int | None = None,
    ) -> list[tuple[int, str, dict[str, Any]]]:
        """Return every locally verified candidate, freshest first."""
        candidates: list[tuple[int, str, dict[str, Any], bytes]] = []
        failures: list[str] = []
        for relay, status, data, detail in results:
            if status != "ok" or data is None:
                if detail:
                    failures.append(f"{relay}: {detail}")
                continue
            try:
                round_number, signature = cls._validate_payload_shape(
                    data, expected_round
                )
                candidates.append((round_number, relay, data, signature))
            except DrandProtocolError as exc:
                failures.append(f"{relay}: {exc}")

        # For latest requests, prefer the highest valid round rather than trusting
        # a lagging/replayed first mirror. For a fixed round all candidates tie.
        candidates.sort(key=lambda candidate: candidate[0], reverse=True)
        verified: list[tuple[int, str, dict[str, Any]]] = []
        for round_number, relay, data, signature in candidates:
            try:
                TLockEngine.verify_round_signature(round_number, signature)
                logger.debug("Verified quicknet round #%s from %s", round_number, relay)
                verified.append((round_number, relay, data))
            except TLockError as exc:
                failures.append(f"{relay}: {exc}")

        if candidates or failures:
            logger.debug("Rejected drand relay responses: %s", "; ".join(failures))
        return verified

    @classmethod
    def get_latest_round(cls, timeout: int = _TIMEOUT) -> dict[str, Any]:
        """Fetch a fresh round corroborated by independent HTTPS relay responses."""
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or timeout <= 0
            or not math.isfinite(timeout)
        ):
            raise ValueError("Timeout must be positive.")
        results = cls._query_relays("public/latest", timeout)
        verified = cls._verified_candidates(results)
        if not verified:
            raise DrandOfflineError("No relay returned a valid latest quicknet beacon.")

        highest_round = verified[0][0]
        corroborating_relays = {
            relay
            for round_number, relay, _data in verified
            if highest_round - round_number <= cls._MAX_LATEST_LAG_ROUNDS
        }
        if len(corroborating_relays) < cls._LATEST_QUORUM:
            raise DrandOfflineError(
                "Latest quicknet round was not corroborated by at least "
                f"{cls._LATEST_QUORUM} relays within "
                f"{cls._MAX_LATEST_LAG_ROUNDS} rounds."
            )
        return verified[0][2]

    @classmethod
    def get_round(
        cls, round_number: int, timeout: int = _TIMEOUT
    ) -> dict[str, Any] | None:
        """Fetch and verify a round, or return ``None`` only while it is future."""
        round_number = cls._validate_round_number(round_number)
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or timeout <= 0
            or not math.isfinite(timeout)
        ):
            raise ValueError("Timeout must be positive.")

        results = cls._query_relays(f"public/{round_number}", timeout)
        selected = cls._select_verified(results, expected_round=round_number)
        if selected is not None:
            return selected

        not_found = any(status == "not_found" for _, status, _, _ in results)
        if not_found and time.time() < cls.round_to_time(round_number):
            return None
        raise DrandOfflineError(
            f"No relay returned a valid quicknet beacon for published round #{round_number}."
        )

    @classmethod
    def get_round_signature(
        cls, round_number: int, timeout: int = _TIMEOUT
    ) -> bytes | None:
        """Return a verified 48-byte signature, or ``None`` for a future round."""
        data = cls.get_round(round_number, timeout=timeout)
        if data is None:
            return None
        _, signature = cls._validate_payload_shape(data, expected_round=round_number)
        return signature

    @classmethod
    def get_lock_criteria(cls, duration_seconds: float) -> dict[str, Any]:
        """Anchor a relative duration to the freshest verified quicknet round.

        Requiring a live verified round prevents a backdated local wall clock from
        turning a nominal future duration into an already-published target round.
        """
        if (
            isinstance(duration_seconds, bool)
            or not isinstance(duration_seconds, (int, float))
            or not math.isfinite(duration_seconds)
            or duration_seconds <= 0
        ):
            raise ValueError("Duration must be a positive finite number of seconds.")

        query_started = time.monotonic()
        latest = cls.get_latest_round()
        query_elapsed = max(0.0, time.monotonic() - query_started)
        latest_round, _ = cls._validate_payload_shape(latest)
        # Cover the anchor's possible age, the complete relay-query duration, and
        # a bounded local sealing/persistence margin. Without the elapsed-query
        # term, slow or timing-out mirrors would silently shorten the requested
        # lock even though the target round itself was valid.
        protected_seconds = (
            duration_seconds + cls.PERIOD + query_elapsed + cls._SEALING_MARGIN_SECONDS
        )
        rounds_to_wait = max(1, math.ceil(protected_seconds / cls.PERIOD))
        target_round = cls._validate_round_number(latest_round + rounds_to_wait)
        lock_timestamp = cls.round_to_time(latest_round)
        unlock_timestamp = cls.round_to_time(target_round)
        return {
            "lock_timestamp": lock_timestamp,
            "requested_unlock_timestamp": lock_timestamp + duration_seconds,
            "unlock_timestamp": unlock_timestamp,
            "target_round": target_round,
            "chain_hash": cls.CHAIN_HASH,
            "anchor_round": latest_round,
            "anchor_query_seconds": query_elapsed,
            "sealing_margin_seconds": cls._SEALING_MARGIN_SECONDS,
        }
