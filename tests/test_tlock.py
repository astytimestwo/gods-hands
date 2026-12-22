"""Offline cryptographic regression tests for the Quicknet tlock engine."""

from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from py_ecc.bls.point_compression import compress_G1, compress_G2
from py_ecc.optimized_bls12_381 import Z1, Z2, field_modulus

from gods_hands import tlock_engine
from gods_hands.drand_constants import CHAIN_HASH
from gods_hands.tlock_engine import TLockEngine, TLockError

# Authentic Quicknet round 1000, retained as an offline interoperability vector.
# randomness = SHA-256(signature).
QUICKNET_ROUND = 1000
QUICKNET_SIGNATURE_HEX = (
    "b44679b9a59af2ec876b1a6b1ad52ea9b1615fc3982b19576350f93447cb1125"
    "e342b73a8dd2bacbe47e4b6b63ed5e39"
)
QUICKNET_RANDOMNESS_HEX = (
    "fe290beca10872ef2fb164d2aa4442de4566183ec51c56ff3cd603d930e54fdd"
)
QUICKNET_SIGNATURE = bytes.fromhex(QUICKNET_SIGNATURE_HEX)

FIXED_DEK = bytes(range(32))
FIXED_SIGMA = b"\x42" * 32
GOLDEN_BUNDLE = {
    "version": "godshands-tlock-v2",
    "chain_hash": CHAIN_HASH,
    "target_round": QUICKNET_ROUND,
    "u": (
        "af66518fd53f18295eab4fff10ca31ba5008eb25942c9a24905d4ff649a75a0e"
        "f0da790c0cb59846f0593579affca388154404f8575d42d80499b01f5432b811"
        "363d7f57e932f542f92ea5e967e7c81f63d5bf44d8ebefdbe10341161c8e3410"
    ),
    "v": "d22ea6f35f9b4f5eb76b8e5d5816a90429eeae146320371fa532913cf4eb7f0e",
    "w": "02bd24b69f8c646fa0872cd54008280d87778c758b89f53e9bbed332e3520f6d",
}


def _compressed_g1(point) -> bytes:
    return int(compress_G1(point)).to_bytes(48, "big")


def _compressed_g2(point) -> str:
    z1, z2 = compress_G2(point)
    return (int(z1).to_bytes(48, "big") + int(z2).to_bytes(48, "big")).hex()


def _flip_first_bit(encoded: str) -> str:
    value = bytearray.fromhex(encoded)
    value[0] ^= 1
    return value.hex()


def test_authentic_quicknet_signature_verifies_and_decrypts_golden_bundle():
    signature_point = TLockEngine.verify_round_signature(
        QUICKNET_ROUND, QUICKNET_SIGNATURE
    )

    assert signature_point is not None
    assert TLockEngine.decrypt_dek(GOLDEN_BUNDLE, QUICKNET_SIGNATURE) == FIXED_DEK


def test_fixed_entropy_encryption_matches_golden_interoperability_bundle():
    with patch(
        "gods_hands.tlock_engine.os.urandom", return_value=FIXED_SIGMA
    ) as entropy:
        wrapped = TLockEngine.encrypt_dek(FIXED_DEK, QUICKNET_ROUND)

    entropy.assert_called_once_with(TLockEngine.DEK_SIZE)
    assert wrapped == GOLDEN_BUNDLE


def test_authentic_signature_is_bound_to_its_exact_round():
    with pytest.raises(TLockError, match="not valid for pinned quicknet round"):
        TLockEngine.verify_round_signature(QUICKNET_ROUND + 1, QUICKNET_SIGNATURE)


@pytest.mark.parametrize("field", ["v", "w"])
def test_ciphertext_tampering_fails_the_cca_proof(field):
    tampered = deepcopy(GOLDEN_BUNDLE)
    tampered[field] = _flip_first_bit(tampered[field])

    with pytest.raises(TLockError, match="CCA proof is invalid"):
        TLockEngine.decrypt_dek(tampered, QUICKNET_SIGNATURE)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("version", "tlock-v1", "Legacy tlock-v1"),
        ("version", "future-format", "Unsupported tlock bundle version"),
        ("chain_hash", "00" * 32, "untrusted drand chain"),
        ("target_round", 0, "Target round must be"),
        ("target_round", True, "Target round must be"),
        ("v", "00" * 31, "v must be exactly 32 bytes"),
        ("w", "not-hex" * 9 + "x", "w is not valid hexadecimal"),
    ],
)
def test_malformed_or_untrusted_bundle_metadata_is_rejected(field, value, message):
    malformed = deepcopy(GOLDEN_BUNDLE)
    malformed[field] = value

    with pytest.raises(TLockError, match=message):
        TLockEngine.validate_bundle(malformed)


def test_bundle_requires_an_exact_field_set():
    bundle = deepcopy(GOLDEN_BUNDLE)
    bundle["ignored_extension"] = "must not be ignored"

    with pytest.raises(TLockError, match="Invalid tlock bundle fields"):
        TLockEngine.validate_bundle(bundle)


@pytest.mark.parametrize(
    ("u", "message"),
    [
        ("00" * 95, "u must be exactly 96 bytes"),
        (_compressed_g2(Z2), "u must not be the point at infinity"),
        (
            ((1 << 383).to_bytes(48, "big") + field_modulus.to_bytes(48, "big")).hex(),
            "u is not a canonical compressed G2 point",
        ),
        (
            ((1 << 383).to_bytes(48, "big") + (2).to_bytes(48, "big")).hex(),
            "u is not in the prime-order subgroup",
        ),
    ],
)
def test_malformed_infinite_out_of_field_and_non_subgroup_u_are_rejected(u, message):
    malformed = deepcopy(GOLDEN_BUNDLE)
    malformed["u"] = u

    with pytest.raises(TLockError, match=message):
        TLockEngine.validate_bundle(malformed)


@pytest.mark.parametrize(
    ("signature", "message"),
    [
        (b"\x00" * 47, "Round signature must be exactly 48 bytes"),
        (_compressed_g1(Z1), "Round signature must not be the point at infinity"),
        (
            ((1 << 383) | 4).to_bytes(48, "big"),
            "Round signature is not in the prime-order subgroup",
        ),
    ],
)
def test_malformed_infinite_and_non_subgroup_signatures_are_rejected(
    signature, message
):
    with pytest.raises(TLockError, match=message):
        TLockEngine.verify_round_signature(QUICKNET_ROUND, signature)


@pytest.mark.parametrize("coefficient", [-1, field_modulus])
def test_pairing_serialization_rejects_non_field_coefficients(coefficient):
    malformed = SimpleNamespace(coeffs=(0,) * 11 + (coefficient,))

    with pytest.raises(TLockError, match="outside the base field"):
        TLockEngine._serialize_fq12(malformed)


def test_g2_encoding_is_canonical_on_round_trip():
    _, point, _, _ = TLockEngine.validate_bundle(GOLDEN_BUNDLE)

    assert TLockEngine._serialize_g2(point) == GOLDEN_BUNDLE["u"]


def test_vector_randomness_documentation_matches_signature_hash():
    # Keep this assertion near the golden tlock vector so accidental transcription
    # errors are evident even when the drand-client tests are not selected.
    import hashlib

    assert hashlib.sha256(QUICKNET_SIGNATURE).hexdigest() == QUICKNET_RANDOMNESS_HEX


def test_a_verified_signature_is_paired_once_and_failures_are_not_kept(monkeypatch):
    calls = []
    real_pairing = tlock_engine.pairing

    def counting(*args):
        calls.append(args)
        return real_pairing(*args)

    monkeypatch.setattr(tlock_engine, "pairing", counting)
    for _ in range(3):
        TLockEngine.verify_round_signature(QUICKNET_ROUND, QUICKNET_SIGNATURE)
    assert len(calls) == 2
    for _ in range(2):
        with pytest.raises(TLockError):
            TLockEngine.verify_round_signature(QUICKNET_ROUND + 1, QUICKNET_SIGNATURE)
    assert len(calls) == 6
