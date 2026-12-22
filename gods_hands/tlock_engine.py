"""Drand-backed identity-based wrapping for God's Hands data keys.

The target drand round is hashed exactly as quicknet signs it. Encryption can
therefore be performed offline, while decryption requires the threshold BLS
signature that quicknet publishes for that round.

This module deliberately uses a God's Hands bundle format rather than claiming
wire compatibility with the official ``tle``/age format. Its CCA transform is
the Boneh-Franklin FullIdent construction used by drand's tlock implementation,
with canonical fixed-width serialization for the pairing result.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Mapping
from functools import lru_cache
from typing import Any, cast

from py_ecc.bls.hash_to_curve import hash_to_G1
from py_ecc.bls.point_compression import compress_G2, decompress_G1, decompress_G2
from py_ecc.bls.typing import G1Compressed, G2Compressed
from py_ecc.optimized_bls12_381 import (
    G2,
    b,
    b2,
    curve_order,
    eq,
    field_modulus,
    is_inf,
    is_on_curve,
    multiply,
    pairing,
)

from .drand_constants import BLS_DST_G1, CHAIN_HASH, MAX_ROUND, PUBLIC_KEY_HEX


class TLockError(Exception):
    """A malformed bundle, invalid beacon signature, or decryption failure."""


class TLockEngine:
    """Wrap and unwrap 32-byte DEKs against a pinned quicknet round."""

    FORMAT_VERSION = "godshands-tlock-v2"
    DEK_SIZE = 32
    G1_COMPRESSED_SIZE = 48
    G2_COMPRESSED_SIZE = 96

    _H2_TAG = b"IBE-H2"
    _H3_TAG = b"IBE-H3"
    _H4_TAG = b"IBE-H4"
    _pk_g2_cached = None

    @staticmethod
    def _validate_round(round_number: Any) -> int:
        if (
            isinstance(round_number, bool)
            or not isinstance(round_number, int)
            or not 1 <= round_number <= MAX_ROUND
        ):
            raise TLockError(f"Target round must be an integer from 1 to {MAX_ROUND}.")
        return round_number

    @staticmethod
    def _decode_hex(value: Any, field: str, expected_size: int) -> bytes:
        if not isinstance(value, str) or len(value) != expected_size * 2:
            raise TLockError(
                f"{field} must be exactly {expected_size} bytes of hexadecimal data."
            )
        try:
            decoded = bytes.fromhex(value)
        except ValueError as exc:
            raise TLockError(f"{field} is not valid hexadecimal data.") from exc
        if len(decoded) != expected_size:
            raise TLockError(f"{field} must decode to exactly {expected_size} bytes.")
        return decoded

    @staticmethod
    def _validate_subgroup_point(point: Any, curve_b: Any, field: str) -> Any:
        if is_inf(point):
            raise TLockError(f"{field} must not be the point at infinity.")
        if not is_on_curve(point, curve_b):
            raise TLockError(f"{field} is not on the BLS12-381 curve.")
        if not is_inf(multiply(point, curve_order)):
            raise TLockError(f"{field} is not in the prime-order subgroup.")
        return point

    @classmethod
    def _get_pk_g2(cls):
        """Parse, validate, and cache the pinned quicknet G2 public key."""
        if cls._pk_g2_cached is None:
            try:
                raw = bytes.fromhex(PUBLIC_KEY_HEX)
                point = decompress_G2(
                    G2Compressed(
                        (
                            int.from_bytes(raw[:48], "big"),
                            int.from_bytes(raw[48:], "big"),
                        )
                    )
                )
                cls._pk_g2_cached = cls._validate_subgroup_point(
                    point, b2, "Pinned quicknet public key"
                )
            except TLockError:
                raise
            except Exception as exc:
                raise TLockError(
                    f"Pinned quicknet public key is invalid: {exc}"
                ) from exc
        return cls._pk_g2_cached

    @classmethod
    def _hash_round_to_g1(cls, round_number: int):
        """Map ``SHA256(uint64_be(round))`` into quicknet's G1 domain."""
        round_number = cls._validate_round(round_number)
        identity = hashlib.sha256(round_number.to_bytes(8, "big")).digest()
        # py-ecc annotates an instance, but its API requires a hash constructor.
        return hash_to_G1(identity, BLS_DST_G1, cast(Any, hashlib.sha256))

    @classmethod
    def _serialize_fq12(cls, element: Any) -> bytes:
        """Canonical 12 x 48-byte big-endian serialization of a GT element."""
        coeffs = getattr(element, "coeffs", None)
        if not isinstance(coeffs, tuple) or len(coeffs) != 12:
            raise TLockError("Unexpected BLS12-381 pairing representation.")
        encoded = bytearray()
        for coefficient in coeffs:
            value = int(coefficient)
            if not 0 <= value < field_modulus:
                raise TLockError("Pairing coefficient is outside the base field.")
            encoded.extend(value.to_bytes(48, "big"))
        return bytes(encoded)

    @classmethod
    def _serialize_g2(cls, point: Any) -> str:
        z1, z2 = compress_G2(point)
        return (z1.to_bytes(48, "big") + z2.to_bytes(48, "big")).hex()

    @classmethod
    def _deserialize_g2(cls, encoded: Any):
        raw = cls._decode_hex(encoded, "u", cls.G2_COMPRESSED_SIZE)
        try:
            point = decompress_G2(
                G2Compressed(
                    (int.from_bytes(raw[:48], "big"), int.from_bytes(raw[48:], "big"))
                )
            )
        except Exception as exc:
            raise TLockError(
                f"u is not a canonical compressed G2 point: {exc}"
            ) from exc
        return cls._validate_subgroup_point(point, b2, "u")

    @classmethod
    def _deserialize_signature(cls, signature_bytes: Any):
        if not isinstance(signature_bytes, (bytes, bytearray, memoryview)):
            raise TLockError("Round signature must be bytes-like.")
        raw = bytes(signature_bytes)
        if len(raw) != cls.G1_COMPRESSED_SIZE:
            raise TLockError(
                f"Round signature must be exactly {cls.G1_COMPRESSED_SIZE} bytes."
            )
        try:
            point = decompress_G1(G1Compressed(int.from_bytes(raw, "big")))
        except Exception as exc:
            raise TLockError(
                f"Round signature is not canonical compressed G1: {exc}"
            ) from exc
        return cls._validate_subgroup_point(point, b, "Round signature")

    @staticmethod
    def _xor(left: bytes, right: bytes) -> bytes:
        if len(left) != len(right):
            raise TLockError("Internal IBE length mismatch.")
        return bytes(a ^ b for a, b in zip(left, right))

    @classmethod
    def _h2(cls, element: Any, length: int) -> bytes:
        if not 0 <= length <= hashlib.sha256().digest_size:
            raise TLockError("IBE H2 output length is invalid.")
        return hashlib.sha256(cls._H2_TAG + cls._serialize_fq12(element)).digest()[
            :length
        ]

    @classmethod
    def _h3(cls, sigma: bytes, message: bytes) -> int:
        """Hash sigma and message to a scalar using tlock's rejection sampling."""
        seed = hashlib.sha256(cls._H3_TAG + sigma + message).digest()
        excess_bits = 256 - curve_order.bit_length()
        for counter in range(1, 65_535):
            candidate = bytearray(
                hashlib.sha256(counter.to_bytes(2, "little") + seed).digest()
            )
            if excess_bits:
                candidate[0] >>= excess_bits
            scalar = int.from_bytes(candidate, "big")
            if 0 < scalar < curve_order:
                return scalar
        raise TLockError("IBE scalar rejection sampling failed.")

    @classmethod
    def _h4(cls, sigma: bytes, length: int) -> bytes:
        if not 0 <= length <= hashlib.sha256().digest_size:
            raise TLockError("IBE H4 output length is invalid.")
        return hashlib.sha256(cls._H4_TAG + sigma).digest()[:length]

    @classmethod
    def verify_round_signature(cls, round_number: int, signature_bytes: Any):
        """Verify a quicknet threshold signature against its exact round."""
        round_number = cls._validate_round(round_number)
        if not isinstance(signature_bytes, (bytes, bytearray, memoryview)):
            raise TLockError("Round signature must be bytes-like.")
        return cls._verified_signature(round_number, bytes(signature_bytes))

    @classmethod
    @lru_cache(maxsize=64)
    def _verified_signature(cls, round_number: int, signature_bytes: bytes):
        """Pairing check, remembered per process for (round, signature) pairs.

        A pairing costs over half a second and one unlock meets the same public
        pair several times. Failures raise, and raised results are never cached.
        """
        signature = cls._deserialize_signature(signature_bytes)
        public_key = cls._get_pk_g2()
        identity = cls._hash_round_to_g1(round_number)
        try:
            valid = pairing(public_key, identity) == pairing(G2, signature)
        except Exception as exc:
            raise TLockError(f"Could not verify round signature: {exc}") from exc
        if not valid:
            raise TLockError(
                f"Signature is not valid for pinned quicknet round #{round_number}."
            )
        return signature

    @classmethod
    def validate_bundle_fields(cls, wrapped: Any) -> tuple[int, bytes, bytes, bytes]:
        """Check a v2 bundle's fields and sizes, without any curve arithmetic.

        This is cheap enough to run for every entry whenever a vault is loaded or
        saved. ``validate_bundle`` adds the point check that decryption needs.
        """
        if not isinstance(wrapped, Mapping):
            raise TLockError("Tlock bundle must be a JSON object.")

        version = wrapped.get("version")
        if version == "tlock-v1":
            raise TLockError(
                "Legacy tlock-v1 used an incompatible quicknet hash domain and cannot "
                "be decrypted with genuine drand signatures."
            )
        if version != cls.FORMAT_VERSION:
            raise TLockError(f"Unsupported tlock bundle version: {version!r}.")

        expected_fields = {"version", "chain_hash", "target_round", "u", "v", "w"}
        actual_fields = set(wrapped)
        if actual_fields != expected_fields:
            missing = sorted(expected_fields - actual_fields)
            extra = sorted(actual_fields - expected_fields)
            raise TLockError(
                f"Invalid tlock bundle fields (missing={missing}, extra={extra})."
            )
        if wrapped["chain_hash"] != CHAIN_HASH:
            raise TLockError("Tlock bundle is for an untrusted drand chain.")

        round_number = cls._validate_round(wrapped["target_round"])
        u = cls._decode_hex(wrapped["u"], "u", cls.G2_COMPRESSED_SIZE)
        v = cls._decode_hex(wrapped["v"], "v", cls.DEK_SIZE)
        w = cls._decode_hex(wrapped["w"], "w", cls.DEK_SIZE)
        return round_number, u, v, w

    @classmethod
    def validate_bundle(cls, wrapped: Any) -> tuple[int, Any, bytes, bytes]:
        """Validate and decode a v2 bundle without attempting decryption."""
        round_number, _u, v, w = cls.validate_bundle_fields(wrapped)
        return round_number, cls._deserialize_g2(wrapped["u"]), v, w

    @classmethod
    def encrypt_dek(cls, dek: bytes, target_round: int) -> dict[str, Any]:
        """CCA-wrap a 32-byte DEK for a future quicknet round, entirely offline."""
        if not isinstance(dek, (bytes, bytearray, memoryview)):
            raise TypeError("DEK must be bytes-like.")
        dek = bytes(dek)
        if len(dek) != cls.DEK_SIZE:
            raise ValueError(f"DEK must be exactly {cls.DEK_SIZE} bytes.")
        try:
            target_round = cls._validate_round(target_round)
        except TLockError as exc:
            raise ValueError(str(exc)) from exc

        identity = cls._hash_round_to_g1(target_round)
        public_key = cls._get_pk_g2()
        sigma = os.urandom(cls.DEK_SIZE)
        scalar = cls._h3(sigma, dek)

        u_point = multiply(G2, scalar)
        shared = pairing(public_key, identity) ** scalar
        v = cls._xor(sigma, cls._h2(shared, cls.DEK_SIZE))
        w = cls._xor(dek, cls._h4(sigma, cls.DEK_SIZE))

        return {
            "version": cls.FORMAT_VERSION,
            "chain_hash": CHAIN_HASH,
            "target_round": target_round,
            "u": cls._serialize_g2(u_point),
            "v": v.hex(),
            "w": w.hex(),
        }

    @classmethod
    def decrypt_dek(cls, wrapped: Mapping[str, Any], signature_bytes: bytes) -> bytes:
        """Unwrap a DEK after verifying the pinned-chain signature and CCA proof."""
        try:
            target_round, u_point, v, w = cls.validate_bundle(wrapped)
            signature = cls.verify_round_signature(target_round, signature_bytes)

            shared = pairing(u_point, signature)
            sigma = cls._xor(v, cls._h2(shared, cls.DEK_SIZE))
            dek = cls._xor(w, cls._h4(sigma, cls.DEK_SIZE))

            scalar = cls._h3(sigma, dek)
            if not eq(multiply(G2, scalar), u_point):
                raise TLockError("Tlock CCA proof is invalid; bundle was tampered.")
            return dek
        except TLockError:
            raise
        except Exception as exc:
            raise TLockError(f"Tlock decryption failed: {exc}") from exc
