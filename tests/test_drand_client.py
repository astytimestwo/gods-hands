"""Deterministic offline tests for verified Quicknet relay handling."""

import hashlib
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from py_ecc.bls.point_compression import compress_G1
from py_ecc.optimized_bls12_381 import G1

from gods_hands import drand_client
from gods_hands.drand_client import DrandClient, DrandOfflineError, DrandProtocolError

QUICKNET_ROUND = 1000
QUICKNET_SIGNATURE = bytes.fromhex(
    "b44679b9a59af2ec876b1a6b1ad52ea9b1615fc3982b19576350f93447cb1125"
    "e342b73a8dd2bacbe47e4b6b63ed5e39"
)
QUICKNET_RANDOMNESS = "fe290beca10872ef2fb164d2aa4442de4566183ec51c56ff3cd603d930e54fdd"


def _payload(signature=QUICKNET_SIGNATURE, round_number=QUICKNET_ROUND):
    return {
        "round": round_number,
        "signature": bytes(signature).hex(),
        "randomness": hashlib.sha256(bytes(signature)).hexdigest(),
    }


def _relay_result(relay, status, payload=None, detail=None):
    return relay, status, payload, detail


def test_authentic_round_1000_payload_vector_is_accepted_offline():
    payload = _payload()

    assert payload["randomness"] == QUICKNET_RANDOMNESS
    assert DrandClient._validate_payload_shape(payload, QUICKNET_ROUND) == (
        QUICKNET_ROUND,
        QUICKNET_SIGNATURE,
    )


def test_payload_rejects_randomness_not_derived_from_signature():
    payload = _payload()
    payload["randomness"] = "00" * 32

    with pytest.raises(DrandProtocolError, match=r"SHA-256\(signature\)"):
        DrandClient._validate_payload_shape(payload, QUICKNET_ROUND)


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        ({"round": True}, "round.*integer"),
        ({"round": QUICKNET_ROUND + 1}, "expected"),
        ({"signature": "00" * 47}, "exactly 48 bytes"),
        ({"signature": "z" * 96}, "not hexadecimal"),
        ({"randomness": "00" * 31}, "exactly 32 bytes"),
        ({"randomness": "z" * 64}, "not hexadecimal"),
    ],
)
def test_payload_rejects_malformed_or_mismatched_fields(mutation, message):
    payload = _payload()
    payload.update(mutation)

    with pytest.raises(DrandProtocolError, match=message):
        DrandClient._validate_payload_shape(payload, QUICKNET_ROUND)


def test_fixed_round_fails_over_from_invalid_signature_to_verified_relay():
    # The compressed G1 generator is structurally valid and in the subgroup, but
    # it is not the threshold signature for round 1000. This exercises real BLS
    # verification rather than mocking the trust decision.
    bad_signature = int(compress_G1(G1)).to_bytes(48, "big")
    bad_payload = _payload(signature=bad_signature)
    authentic_payload = _payload()
    relay_results = [
        _relay_result("bad-relay", "ok", bad_payload),
        _relay_result("good-relay", "ok", authentic_payload),
        _relay_result("offline-relay", "error", detail="timeout"),
    ]

    with patch.object(
        DrandClient, "_query_relays", return_value=relay_results
    ) as query:
        selected = DrandClient.get_round(QUICKNET_ROUND, timeout=2)

    assert query.call_args.args[:2] == (f"public/{QUICKNET_ROUND}", 2)
    assert selected == authentic_payload


def test_latest_round_requires_two_corroborating_verified_relays():
    authentic_payload = _payload()
    corroborated = [
        _relay_result("relay-a", "ok", authentic_payload),
        _relay_result("relay-b", "ok", authentic_payload),
    ]
    with patch.object(DrandClient, "_query_relays", return_value=corroborated):
        assert DrandClient.get_latest_round() == authentic_payload

    with (
        patch.object(DrandClient, "_query_relays", return_value=corroborated[:1]),
        pytest.raises(DrandOfflineError, match="not corroborated"),
    ):
        DrandClient.get_latest_round()


def test_latest_round_rejects_widely_divergent_relay_views():
    divergent = [
        _relay_result("relay-a", "ok", _payload(round_number=1000)),
        _relay_result("relay-b", "ok", _payload(round_number=900)),
    ]
    with (
        patch.object(DrandClient, "_query_relays", return_value=divergent),
        patch(
            "gods_hands.drand_client.TLockEngine.verify_round_signature",
            return_value=object(),
        ),
        pytest.raises(DrandOfflineError, match="not corroborated"),
    ):
        DrandClient.get_latest_round()


def test_future_round_404_is_the_only_not_found_case_returning_none():
    target_round = QUICKNET_ROUND
    scheduled = DrandClient.round_to_time(target_round)
    results = [_relay_result("relay", "not_found")]

    with (
        patch.object(DrandClient, "_query_relays", return_value=results),
        patch("gods_hands.drand_client.time.time", return_value=scheduled - 0.001),
    ):
        assert DrandClient.get_round(target_round) is None


@pytest.mark.parametrize("now_offset", [0.0, 0.001, 60.0])
def test_published_round_404_never_silently_looks_future(now_offset):
    target_round = QUICKNET_ROUND
    scheduled = DrandClient.round_to_time(target_round)
    results = [
        _relay_result("relay-a", "not_found"),
        _relay_result("relay-b", "error", detail="timeout"),
    ]

    with (
        patch.object(DrandClient, "_query_relays", return_value=results),
        patch("gods_hands.drand_client.time.time", return_value=scheduled + now_offset),
        pytest.raises(DrandOfflineError, match="not published round #1000 yet"),
    ):
        DrandClient.get_round(target_round)


@pytest.mark.parametrize(
    ("timestamp_offset", "expected_round"),
    [
        (-10.0, 1),
        (0.0, 1),
        (0.001, 2),
        (3.0, 2),
        (3.001, 3),
        (6.0, 3),
    ],
)
def test_time_to_round_uses_first_publication_at_or_after_boundary(
    timestamp_offset, expected_round
):
    timestamp = DrandClient.GENESIS_TIME + timestamp_offset
    round_number = DrandClient.time_to_round(timestamp)

    assert round_number == expected_round
    if timestamp >= DrandClient.GENESIS_TIME:
        assert DrandClient.round_to_time(round_number) >= timestamp
        if round_number > 1:
            assert DrandClient.round_to_time(round_number - 1) < timestamp


@pytest.mark.parametrize(
    ("duration", "expected_target"),
    [(0.001, 1012), (3.0, 1012), (3.001, 1013), (6.0, 1013)],
)
def test_lock_criteria_rounds_up_and_preserves_requested_future(
    duration, expected_target
):
    with (
        patch.object(DrandClient, "get_latest_round", return_value=_payload()),
        patch("gods_hands.drand_client.time.monotonic", side_effect=[10.0, 10.0]),
    ):
        criteria = DrandClient.get_lock_criteria(duration)

    assert criteria["anchor_round"] == QUICKNET_ROUND
    assert criteria["target_round"] == expected_target
    assert criteria["lock_timestamp"] == DrandClient.round_to_time(QUICKNET_ROUND)
    assert criteria["unlock_timestamp"] == DrandClient.round_to_time(expected_target)
    assert criteria["unlock_timestamp"] >= criteria["requested_unlock_timestamp"]
    assert criteria["anchor_query_seconds"] >= 0
    assert criteria["sealing_margin_seconds"] == 30.0


def test_lock_criteria_accounts_for_elapsed_relay_query_time():
    with (
        patch.object(DrandClient, "get_latest_round", return_value=_payload()),
        patch("gods_hands.drand_client.time.monotonic", side_effect=[10.0, 14.0]),
    ):
        criteria = DrandClient.get_lock_criteria(300.0)

    assert criteria["anchor_query_seconds"] == 4.0
    assert criteria["target_round"] == 1113
    assert criteria["unlock_timestamp"] - criteria["lock_timestamp"] == 339.0


def test_request_one_pins_chain_path_and_normalizes_404(monkeypatch):
    response = SimpleNamespace(status_code=404, close=lambda: None)
    calls = []

    def fake_get(url, timeout, **kwargs):
        calls.append((url, timeout))
        return response

    monkeypatch.setattr(drand_client, "requests", SimpleNamespace(get=fake_get))

    result = DrandClient._request_one("https://relay.example/", "/public/1000", 7)

    assert result == ("not_found", None, None)
    assert calls == [
        (
            f"https://relay.example/{DrandClient.CHAIN_HASH}/public/1000",
            (3.0, 7),
        )
    ]


def test_request_one_contains_transport_and_non_object_json_errors(monkeypatch):
    def fail_get(url, timeout, **kwargs):
        raise TimeoutError(f"timeout fetching {url} after {timeout}")

    monkeypatch.setattr(drand_client, "requests", SimpleNamespace(get=fail_get))
    status, data, detail = DrandClient._request_one("https://relay", "public/1", 1)
    assert (status, data) == ("error", None)
    assert detail.startswith("TimeoutError:")

    response = SimpleNamespace(
        status_code=200,
        raise_for_status=lambda: None,
        iter_content=lambda **kwargs: [b"[]"],
        close=lambda: None,
    )
    monkeypatch.setattr(
        drand_client,
        "requests",
        SimpleNamespace(get=lambda _url, **kwargs: response),
    )
    assert DrandClient._request_one("https://relay", "public/1", 1) == (
        "error",
        None,
        "response root is not a JSON object",
    )
