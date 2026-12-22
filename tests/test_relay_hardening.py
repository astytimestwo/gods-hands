"""Transport and resource bounds without live relay access."""

import json
import threading
import time
from types import SimpleNamespace

import pytest
from hypothesis import given
from hypothesis import strategies as st

from gods_hands import drand_client as dc
from gods_hands.drand_client import DrandClient as Client
from gods_hands.drand_client import DrandError
from tests.test_drand_client import _payload


@pytest.mark.parametrize(
    "status,body,expected",
    [
        (200, json.dumps(_payload()).encode(), "ok"),
        (301, b"", "error"),
        (404, b"", "not_found"),
        (425, b"Requested future beacon", "not_found"),
        (200, b"x" * 17000, "error"),
        (200, b"{", "error"),
        (200, b"[]", "error"),
    ],
)
def test_response_limits_and_close(monkeypatch, status, body, expected):
    closed = []
    response = SimpleNamespace(
        status_code=status,
        close=lambda: closed.append(1),
        raise_for_status=lambda: None,
        iter_content=lambda **k: [body],
    )
    calls = []

    def get(url, **kwargs):
        calls.append(kwargs)
        return response

    monkeypatch.setattr(dc.requests, "get", get)
    assert Client._request_one("https://relay.example", "public/1", 5)[0] == expected
    assert closed == [1]
    assert calls[0] == {"timeout": (3.0, 5), "allow_redirects": False, "stream": True}


@pytest.mark.parametrize(
    "url",
    [
        "http://relay.example",
        "https://user:password@relay.example",
        "file:///tmp/data",
        "https://",
    ],
)
def test_untrusted_relay_urls_never_requested(monkeypatch, url):
    monkeypatch.setattr(
        dc.requests, "get", lambda *a, **k: pytest.fail("unexpected request")
    )
    assert Client._request_one(url, "public/1", 5)[0] == "error"


def test_slow_body_is_bounded(monkeypatch):
    ticks = iter([0, 10])
    monkeypatch.setattr(dc.time, "monotonic", lambda: next(ticks))
    response = SimpleNamespace(
        status_code=200,
        close=lambda: None,
        raise_for_status=lambda: None,
        iter_content=lambda **k: [b"{}"],
    )
    monkeypatch.setattr(dc.requests, "get", lambda *a, **k: response)
    assert "time budget" in Client._request_one("https://relay", "public/1", 5)[2]


@pytest.mark.parametrize("timeout", [True, 0, -1, float("nan"), float("inf"), "5"])
def test_invalid_timeouts_rejected(timeout):
    for call in [
        lambda: Client.get_round(1, timeout),
        lambda: Client.get_latest_round(timeout),
    ]:
        with pytest.raises(ValueError):
            call()


@pytest.mark.parametrize("value", [True, 0, -1, 2**64, "1", None])
def test_invalid_rounds_rejected(value):
    with pytest.raises(ValueError):
        Client.round_to_time(value)


@pytest.mark.parametrize("value", [True, float("nan"), float("inf"), "1", None])
def test_invalid_times_rejected(value):
    with pytest.raises(ValueError):
        Client.time_to_round(value)
    with pytest.raises(ValueError):
        Client.get_lock_criteria(value)


def test_parallel_relay_failures_are_contained(monkeypatch):
    monkeypatch.setattr(Client, "RELAYS", ("a", "b"))

    def query(relay, *a):
        if relay == "a":
            raise RuntimeError("broken worker")
        return "ok", _payload(), None

    monkeypatch.setattr(Client, "_request_one", query)
    results = Client._query_relays("public/1000", 1)
    assert len(results) == 2
    assert {r[1] for r in results} == {"ok", "error"}
    with pytest.raises(DrandError):
        Client.get_latest_round()


def test_no_verified_relay_and_signature_helpers(monkeypatch):
    monkeypatch.setattr(
        Client, "_query_relays", lambda *a: [("relay", "error", None, "offline")]
    )
    with pytest.raises(DrandError):
        Client.get_latest_round()
    monkeypatch.setattr(Client, "get_round", lambda *a, **k: None)
    assert Client.get_round_signature(1000) is None
    monkeypatch.setattr(Client, "get_round", lambda *a, **k: _payload())
    assert Client.get_round_signature(1000).hex() == _payload()["signature"]


@given(
    st.one_of(
        st.none(), st.booleans(), st.integers(), st.text(), st.lists(st.integers())
    )
)
def test_untrusted_json_roots_are_rejected(value):
    with pytest.raises(DrandError):
        Client._validate_payload_shape(value)


@given(
    st.floats(
        min_value=1692803367,
        max_value=2000000000,
        allow_nan=False,
        allow_infinity=False,
    )
)
def test_rounding_never_selects_an_earlier_publication(timestamp):
    round_number = Client.time_to_round(timestamp)
    assert Client.round_to_time(round_number) >= timestamp
    assert round_number == 1 or Client.round_to_time(round_number - 1) < timestamp


def test_a_trickling_relay_cannot_hold_up_the_query(monkeypatch):
    release = threading.Event()
    monkeypatch.setattr(Client, "RELAYS", ("slow", "a", "b"))

    def query(relay, *a):
        if relay == "slow":
            release.wait(30)
        return "ok", _payload(), None

    monkeypatch.setattr(Client, "_request_one", query)
    started = time.monotonic()
    try:
        results = Client._query_relays("public/latest", 0.2)
    finally:
        release.set()
    assert time.monotonic() - started < 5
    assert {r[0] for r in results if r[1] == "ok"} == {"a", "b"}
    assert ("slow", "error", None, "relay exceeded the query deadline") in results


def test_a_fixed_round_does_not_wait_for_slower_relays(monkeypatch):
    release = threading.Event()
    monkeypatch.setattr(Client, "RELAYS", ("slow", "bad", "good"))

    def query(relay, *a):
        if relay == "slow":
            release.wait(30)
        return "ok", dict(_payload(), round=1000 if relay == "good" else 7), None

    monkeypatch.setattr(Client, "_request_one", query)
    started = time.monotonic()
    try:
        assert Client.get_round(1000, 20) == _payload()
    finally:
        release.set()
    assert time.monotonic() - started < 10


@pytest.mark.parametrize(
    "status,offset,message",
    [
        ("error", -60, "not due yet"),
        ("not_found", 60, "Check the clock"),
        ("error", 60, "published round"),
    ],
)
def test_unavailable_rounds_say_what_is_known(monkeypatch, status, offset, message):
    monkeypatch.setattr(Client, "_query_relays", lambda *a: [("r", status, None, None)])
    now = Client.round_to_time(1000) + offset
    monkeypatch.setattr(dc.time, "time", lambda: now)
    with pytest.raises(DrandError, match=message):
        Client.get_round(1000)


def test_relays_may_add_fields_or_drop_randomness():
    extended = dict(_payload(), previous_signature="00")
    minimal = {k: v for k, v in _payload().items() if k != "randomness"}
    for payload in (extended, minimal):
        assert Client._validate_payload_shape(payload, 1000)[0] == 1000
    with pytest.raises(DrandError, match="missing fields"):
        Client._validate_payload_shape({"round": 1000})
