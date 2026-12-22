"""Synthetic GUI/service tests; no relay traffic or personal vault access."""

import json
import threading
import time
from concurrent.futures import Future
from datetime import datetime, timezone

import pytest

from gods_hands.drand_client import DrandClient, DrandOfflineError
from gods_hands.gui_bridge import (
    RESULT_SECONDS,
    SECRET_RESULT_SECONDS,
    DesktopBridge,
    _Job,
)
from gods_hands.gui_models import ApplicationError, ItemState, derive_state
from gods_hands.gui_service import ApplicationService, ExpiringValues, safe_problem
from gods_hands.vault_logic import (
    Vault,
    VaultBusyError,
    VaultDeadlineError,
    VaultError,
    VaultLockedError,
    VaultOfflineError,
    VaultOutputError,
)
from tests.test_tlock import QUICKNET_SIGNATURE


class Dialogs:
    source = None
    destination = None

    def choose_file(self):
        return self.source

    def save_file(self, filename):
        return self.destination


@pytest.fixture
def service(tmp_path, monkeypatch):
    monkeypatch.setattr(
        Vault, "_get_machine_id", lambda *a, **k: b"synthetic-gui-device"
    )
    monkeypatch.setattr(
        DrandClient,
        "_query_relays",
        lambda *a: pytest.fail("Live relay access is forbidden"),
    )
    monkeypatch.setattr(
        DrandClient,
        "get_lock_criteria",
        lambda seconds: {
            "target_round": 1000,
            "anchor_round": 900,
            "unlock_timestamp": DrandClient.round_to_time(1000),
        },
    )
    monkeypatch.setattr(DrandClient, "get_latest_round", lambda: {"round": 900})
    monkeypatch.setattr(
        DrandClient, "get_round_signature", lambda target: QUICKNET_SIGNATURE
    )
    vault = Vault(str(tmp_path / "test-vault.json"))
    return ApplicationService(vault, Dialogs())


def secret_item(service):
    preview = service.preview_time("duration", "10m")
    service.create_secret_lock(
        "Private notes", "synthetic-private-payload", preview["token"]
    )
    return service.list_items()["items"][0]


def test_create_secret_metadata_never_contains_payload(service, caplog, capsys):
    item = secret_item(service)
    assert item["type"] == "secret"
    assert item["state"] == "TIME_REACHED"  # published fixture, not unverified Ready
    serialized = json.dumps(service.list_items())
    for forbidden in (
        "synthetic-private-payload",
        "wrapped_dek",
        "secret_enc",
        "round_signature",
        "machine_seed",
    ):
        assert forbidden not in serialized
    assert "synthetic-private-payload" not in caplog.text + capsys.readouterr().out


def test_time_reached_waits_for_verified_material(service, monkeypatch):
    item = secret_item(service)
    monkeypatch.setattr(DrandClient, "get_round_signature", lambda target: None)
    assert service.check_release(item["id"])["state"] == "WAITING_FOR_RELEASE"
    monkeypatch.setattr(
        DrandClient, "get_round_signature", lambda target: QUICKNET_SIGNATURE
    )
    assert service.check_release(item["id"])["state"] == "READY"


def test_reveal_requires_handle_and_expires(service):
    item = secret_item(service)
    reveal = service.reveal_secret(item["id"])
    assert "secret" not in reveal
    assert service.read_secret(reveal["token"]) == {
        "secret": "synthetic-private-payload"
    }
    service.forget_secret(reveal["token"])
    with pytest.raises(ApplicationError):
        service.read_secret(reveal["token"])
    assert service.list_items()["items"][0]["state"] == "REVEALED"


def test_file_picker_lock_recovery_no_overwrite_and_original_retained(
    service, tmp_path
):
    source = tmp_path / "source.bin"
    source.write_bytes(b"synthetic file data" * 100)
    service._dialogs.source = str(source)
    selected = service.pick_file()
    assert set(selected) == {"token", "filename", "size"}
    service.create_file_lock(
        "Document", selected["token"], service.preview_time("duration", "1h")["token"]
    )
    item = service.list_items()["items"][0]
    assert item["size"] == source.stat().st_size
    output = tmp_path / "recovered.bin"
    service._dialogs.destination = str(output)
    assert service.recover_file(item["id"])["cancelled"] is False
    assert output.read_bytes() == source.read_bytes()
    with pytest.raises(VaultError, match="already exists"):
        service.recover_file(item["id"])
    assert output.read_bytes() == source.read_bytes()


def test_cancel_file_dialogs_make_no_changes(service):
    assert service.pick_file() is None
    assert service.list_items()["items"] == []


def test_changed_source_requires_reselection(service, tmp_path):
    source = tmp_path / "source.txt"
    source.write_text("first")
    selected = service.register_file(str(source))
    source.write_text("different")
    with pytest.raises(ApplicationError) as exc:
        service.create_file_lock(
            "file", selected["token"], service.preview_time("duration", "1h")["token"]
        )
    assert exc.value.problem.code == "SOURCE_CHANGED"
    assert service.list_items()["items"] == []


def test_delete_requires_confirmation_and_unchanged_revision(service):
    item = secret_item(service)
    confirmation = service.prepare_delete(item["id"])
    with pytest.raises(ApplicationError):
        service.delete_item(confirmation["token"], False)
    assert len(service.list_items()["items"]) == 1
    service._vault.delete_lock(item["name"])
    secret_item(service)
    with pytest.raises(VaultError, match="changed"):
        service.delete_item(confirmation["token"], True)
    assert len(service.list_items()["items"]) == 1
    latest = service.list_items()["items"][0]
    confirmed = service.prepare_delete(latest["id"])
    assert service.delete_item(confirmed["token"], True)["deleted"]


def test_cached_signature_changes_do_not_break_item_identity(service):
    item = secret_item(service)
    service.reveal_secret(item["id"])
    assert service.list_items()["items"][0]["id"] == item["id"]
    assert (
        service._vault.check_release(item["name"])["verification"] == "cached_verified"
    )


def test_network_failure_preserves_data_and_reports_waiting(service, monkeypatch):
    item = secret_item(service)

    def offline(*args):
        raise DrandOfflineError("synthetic relay failure")

    monkeypatch.setattr(DrandClient, "get_round_signature", offline)
    with pytest.raises(VaultOfflineError):
        service.check_release(item["id"])
    assert service.list_items()["items"][0]["state"] == "WAITING_FOR_RELEASE"
    monkeypatch.setattr(DrandClient, "get_latest_round", offline)
    assert service.network_status()["state"] == "unavailable"


def test_wrong_device_and_corruption_fail_closed(service):
    secret_item(service)
    service._vault._machine_seed = b"other device"
    service._vault._vault_integrity_key = b"other device"
    service._vault._get_machine_id = lambda **kwargs: b"other device"
    with pytest.raises(VaultError) as exc:
        service.list_items()
    assert safe_problem(exc.value, "list").code == "INTEGRITY_ERROR"


@pytest.mark.parametrize("document", ["not json", "", '{"schema":"5.0","items":{}}'])
def test_malformed_or_unsupported_vault_is_not_empty(service, document):
    service._vault.file_path.write_text(document)
    before = service._vault.file_path.read_bytes()
    with pytest.raises(VaultError):
        service.list_items()
    assert service._vault.file_path.read_bytes() == before


@pytest.mark.parametrize("value", ["10m", "2h", "3d", "2w"])
def test_duration_presets_resolve_in_python(service, value):
    preview = service.preview_time("duration", value)
    assert preview["estimated_after"] >= preview["requested_at"] + 30
    assert preview["is_estimate"] is True


@pytest.mark.parametrize("value", ["0m", "-2h", "99999999w", "nan", "tomorrow", "1"])
def test_invalid_times_rejected(service, value):
    with pytest.raises((ApplicationError, ValueError)):
        service.preview_time("duration", value)


def test_naive_exact_time_rejected(service):
    with pytest.raises(ValueError):
        service.preview_time("exact", "2030-01-01T12:00")


def test_expiring_values_drop_references():
    now = [0.0]
    values = ExpiringValues(lambda: now[0])
    token = values.put("synthetic", 15)
    now[0] = 16
    with pytest.raises(ApplicationError):
        values.get(token)
    assert not values._values


def test_preferences_are_allowlisted_and_never_store_vault_data(service):
    settings = service.settings()["preferences"]
    settings["theme"] = "light"
    assert service.set_preferences(settings)["theme"] == "light"
    for key in ("secret", "file_path", "name", "search"):
        with pytest.raises(ValueError):
            service.set_preferences({**settings, key: "synthetic-private-payload"})
    assert "synthetic-private-payload" not in service._preferences_path.read_text()


@pytest.mark.parametrize(
    "exc",
    [
        RuntimeError("synthetic-private-payload"),
        ValueError("synthetic-private-payload"),
        OSError("synthetic-private-payload"),
        VaultOfflineError("synthetic-private-payload"),
    ],
)
def test_error_serialization_never_includes_exception_payload(exc):
    assert "synthetic-private-payload" not in json.dumps(
        safe_problem(exc, "test").to_dict()
    )


def test_deterministic_state_machine():
    item = {"unlock_timestamp": 1000, "mode": "tlock"}
    assert derive_state(item, 0) == ItemState.LOCKED
    assert derive_state(item, 900) == ItemState.AVAILABLE_SOON
    assert derive_state(item, 1000) == ItemState.TIME_REACHED
    assert derive_state(item, 1000, waiting=True) == ItemState.WAITING_FOR_RELEASE
    assert derive_state(item, 1000, verified=True) == ItemState.READY
    assert derive_state(item, 1000, revealed=True) == ItemState.REVEALED
    assert (
        derive_state({**item, "bundle_version": "tlock-v1"}, 1000)
        == ItemState.UNSUPPORTED
    )
    assert derive_state({**item, "payload_missing": True}, 1000) == ItemState.CORRUPTED


def test_bridge_is_narrow_sanitized_and_single_use(service):
    bridge = DesktopBridge(service)
    try:
        assert not bridge.submit("register_file", {"selected": "anything"})["ok"]
        assert not bridge.submit("list_items", {"unexpected": "value"})["ok"]
        request = bridge.submit("list_items", {})
        assert request["ok"]
        assert not bridge.submit("list_items", {})["ok"]
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            result = bridge.poll(request["job_id"])
            if not result.get("pending"):
                break
            time.sleep(0.01)
        assert result["data"] == {
            "items": [],
            "now": pytest.approx(time.time(), abs=2),
            "network": {"state": "not_checked", "checked_at": None, "round": None},
        }
        assert not bridge.poll(request["job_id"])["ok"]
        bridge._revoke()
        assert not bridge.submit("list_items", {})["ok"]
    finally:
        bridge._close()


@pytest.mark.parametrize("method", ["reveal", "reveal_to_file"])
def test_vault_rejects_replaced_selection_before_decryption(
    service, monkeypatch, tmp_path, method
):
    item = secret_item(service)
    original_key = service._vault._entry_key
    service._vault.delete_lock(item["name"])
    secret_item(service)
    monkeypatch.setattr(
        service._vault,
        "_entry_key",
        lambda *_: pytest.fail("Must not decrypt a replaced item"),
    )
    args = (
        (item["name"], tmp_path / "output")
        if method == "reveal_to_file"
        else (item["name"],)
    )
    with pytest.raises(VaultError, match="Entry changed"):
        getattr(service._vault, method)(*args, expected_revision=item["id"])
    monkeypatch.setattr(service._vault, "_entry_key", original_key)
    assert not (tmp_path / "output").exists()


def test_service_forwards_revision_to_vault_at_reveal_boundary(service, monkeypatch):
    item = secret_item(service)

    def reveal(name, *, expected_revision):
        assert name == item["name"] and expected_revision == item["id"]
        raise VaultError("Entry changed")

    monkeypatch.setattr(service._vault, "reveal", reveal)
    with pytest.raises(VaultError, match="Entry changed"):
        service.reveal_secret(item["id"])
    assert not service._secrets._values


def test_exact_time_is_rechecked_at_confirmation(service):
    now = [1800000000.0]
    service._clock = lambda: now[0]
    when = datetime.fromtimestamp(now[0] + 10, timezone.utc).isoformat()
    preview = service.preview_time("exact", when)
    now[0] += 11
    with pytest.raises(ApplicationError) as exc:
        service.create_secret_lock("late", "synthetic", preview["token"])
    assert exc.value.problem.code == "INVALID_TIME"
    assert not service.list_items()["items"]


@pytest.mark.parametrize(
    "preferences", [{"hide_after": 15.0}, {"descending": 1}, {"theme": "remote"}, []]
)
def test_preferences_reject_invalid_types(service, preferences):
    with pytest.raises(ValueError):
        service.set_preferences(preferences)


def test_persisted_preferences_round_trip_and_invalid_file_defaults(service):
    service.set_preferences({"theme": "light", "sort": "name", "filter": "ready"})
    reopened = ApplicationService(service._vault, service._dialogs)
    assert reopened.settings()["preferences"]["theme"] == "light"
    service._preferences_path.write_text("{}" * 3000)
    assert (
        ApplicationService(service._vault, service._dialogs).settings()["preferences"][
            "theme"
        ]
        == "dark"
    )
    service._preferences_path.write_text("invalid JSON")
    assert (
        ApplicationService(service._vault, service._dialogs).settings()["preferences"][
            "theme"
        ]
        == "dark"
    )


def test_capability_types_cannot_be_substituted(service, tmp_path):
    source = tmp_path / "synthetic.txt"
    source.write_text("synthetic")
    file_token = service.register_file(str(source))["token"]
    with pytest.raises(ValueError):
        service.create_secret_lock("test", "synthetic", file_token)
    time_token = service.preview_time("duration", "1h")["token"]
    with pytest.raises(ValueError):
        service.delete_item(time_token, True)
    time_token = service.preview_time("duration", "1h")["token"]
    with pytest.raises(ValueError):
        service.create_file_lock("test", time_token, time_token)
    assert not service.list_items()["items"]


def test_capability_store_is_bounded_and_consumed_once():
    values = ExpiringValues()
    tokens = [values.put(index, 60) for index in range(ExpiringValues.LIMIT + 8)]
    assert len(values._values) == ExpiringValues.LIMIT
    with pytest.raises(ApplicationError) as exc:
        values.get(tokens[0])  # the oldest selections make room for new ones
    assert exc.value.problem.code == "EXPIRED"
    assert values.get(tokens[-1], consume=True) == ExpiringValues.LIMIT + 7
    with pytest.raises(ApplicationError):
        values.get(tokens[-1])
    values.clear()
    assert not values._values


@pytest.mark.parametrize(
    "exc, code",
    [
        (VaultLockedError("private", 60), "LOCKED"),
        (VaultError("Entry changed private"), "STALE_ITEM"),
        (VaultError("Unsupported vault schema private"), "UNSUPPORTED"),
        (VaultError("Destination already exists private"), "DESTINATION_EXISTS"),
        (VaultError("cleanup failed private"), "CLEANUP_FAILED"),
        (VaultError("missing payload private"), "CORRUPTED"),
        (VaultBusyError("private"), "VAULT_BUSY"),
        (VaultDeadlineError("private"), "SEALING_TIMEOUT"),
        (VaultOutputError("private"), "DESTINATION_UNAVAILABLE"),
        (FileExistsError("private"), "DESTINATION_EXISTS"),
        (FileNotFoundError("private"), "NOT_FOUND"),
    ],
)
def test_known_failures_have_safe_actionable_categories(exc, code):
    value = safe_problem(exc, "test")
    assert value.code == code
    assert all(value.to_dict().values())
    assert "private" not in json.dumps(value.to_dict())


def test_missing_and_truncated_file_payloads_are_not_ready(service, tmp_path):
    source = tmp_path / "synthetic.bin"
    source.write_bytes(b"synthetic")
    selected = service.register_file(str(source))
    service.create_file_lock(
        "file", selected["token"], service.preview_time("duration", "1h")["token"]
    )
    item = service.list_items()["items"][0]
    assert service.recover_file(item["id"]) == {"cancelled": True}
    with pytest.raises(ValueError):
        service.reveal_secret(item["id"])
    record = service._vault._load_raw()["items"]["file"]
    payload = service._vault._enc_path(record["enc_id"])
    payload.write_bytes(b"bad")
    assert service.get_item(item["id"])["state"] == "CORRUPTED"
    assert service.get_item(item["id"])["size"] is None
    payload.unlink()
    assert service.get_item(item["id"])["state"] == "CORRUPTED"
    assert source.read_bytes() == b"synthetic"


def test_async_bridge_stays_responsive_and_discards_results_after_revocation(
    service, monkeypatch
):
    started = threading.Event()
    finish = threading.Event()

    def slow_list():
        started.set()
        assert finish.wait(5)
        return {"items": []}

    monkeypatch.setattr(service, "list_items", slow_list)
    bridge = DesktopBridge(service)
    try:
        token = service._secrets.put("synthetic", 60)
        result = bridge.submit("list_items", {})
        assert started.wait(5)
        assert bridge._busy()
        assert bridge.poll(result["job_id"]) == {"ok": True, "pending": True}
        assert bridge.forget_secret(token)["ok"]
        assert not service._secrets._values
        bridge._revoke()
        finish.set()
        future = bridge._jobs[result["job_id"]].future
        assert future.result(timeout=5)["error"]["code"] == "BRIDGE_UNAVAILABLE"
        assert not bridge.forget_secret(token)["ok"]
    finally:
        finish.set()
        bridge._close()


def test_bridge_rejects_oversized_and_untyped_requests(service):
    bridge = DesktopBridge(service)
    try:
        for operation, payload in [
            ([], {}),
            ("list_items", []),
            ("get_item", {"item_id": 1}),
            ("get_item", {"item_id": "a" * 513}),
            (
                "create_secret_lock",
                {
                    "name": "x",
                    "secret": "x" * (Vault.MAX_SECRET_BYTES + 1),
                    "time_token": "x",
                },
            ),
        ]:
            assert not bridge.submit(operation, payload)["ok"]
        assert not bridge.submit("list_items", {}, "extra")["ok"]
        assert not bridge.forget_secret([])["ok"]
        assert not bridge.forget_secret("x", "extra")["ok"]
        assert not bridge.poll([])["ok"]
        assert not bridge.poll("x", "extra")["ok"]
        assert not bridge._jobs
    finally:
        bridge._close()


def test_reaper_expires_abandoned_capabilities_and_completed_results(service):
    bridge = DesktopBridge(service)
    try:
        future = Future()
        future.set_result({"ok": True, "data": {"secret": "synthetic"}})
        bridge._jobs["abandoned"] = _Job(future, 60, time.monotonic() - 61)
        service._secrets.put("synthetic", -1)
        deadline = time.monotonic() + 5
        while "abandoned" in bridge._jobs and time.monotonic() < deadline:
            time.sleep(0.01)
        assert not bridge._jobs
        assert not service._secrets._values
    finally:
        bridge._close()


def test_unavailable_release_revokes_previous_ready_status(service, monkeypatch):
    item = secret_item(service)
    assert service.check_release(item["id"])["state"] == "READY"
    monkeypatch.setattr(DrandClient, "get_round_signature", lambda *_: None)
    assert service.check_release(item["id"])["state"] == "WAITING_FOR_RELEASE"
    assert service.get_item(item["id"])["verification"] == "not_checked"


def test_network_failure_during_reveal_is_waiting_not_still_ready(service, monkeypatch):
    item = secret_item(service)
    assert service.check_release(item["id"])["state"] == "READY"

    def offline(*_):
        raise DrandOfflineError("synthetic")

    monkeypatch.setattr(DrandClient, "get_round_signature", offline)
    with pytest.raises(VaultOfflineError):
        service.reveal_secret(item["id"])
    assert service.get_item(item["id"])["state"] == "WAITING_FOR_RELEASE"
    assert service.settings()["network"]["state"] == "unavailable"
    assert service.list_items()["network"]["state"] == "unavailable"


def test_payload_authentication_failure_persists_until_successful_recovery(
    service, tmp_path
):
    source = tmp_path / "source.bin"
    source.write_bytes(b"synthetic file payload")
    selected = service.register_file(str(source))
    service.create_file_lock(
        "file", selected["token"], service.preview_time("duration", "1h")["token"]
    )
    item = service.list_items()["items"][0]
    assert service.check_release(item["id"])["state"] == "READY"
    record = service._vault._load_raw()["items"]["file"]
    payload = service._vault._enc_path(record["enc_id"])
    original = payload.read_bytes()
    payload.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    destination = tmp_path / "recovered.bin"
    service._dialogs.destination = str(destination)
    with pytest.raises(VaultError):
        service.recover_file(item["id"])
    assert service.get_item(item["id"])["state"] == "CORRUPTED"
    assert service.list_items()["items"][0]["state"] == "CORRUPTED"
    # A valid signature alone does not erase a known payload-authentication failure.
    assert service.check_release(item["id"])["state"] == "CORRUPTED"
    assert not destination.exists()
    payload.write_bytes(original)
    assert service.recover_file(item["id"])["cancelled"] is False
    assert service.get_item(item["id"])["state"] == "REVEALED"
    assert destination.read_bytes() == source.read_bytes()
    assert not service._item_failures


def test_item_integrity_failure_is_redacted_and_cleared_for_replacement(
    service, monkeypatch
):
    item = secret_item(service)

    def invalid(*args, **kwargs):
        raise VaultError("Secret authentication failed; wrong device synthetic-secret")

    monkeypatch.setattr(service._vault, "reveal", invalid)
    with pytest.raises(VaultError):
        service.reveal_secret(item["id"])
    listing = service.list_items()
    assert listing["items"][0]["state"] == "INTEGRITY_ERROR"
    assert "synthetic-secret" not in json.dumps(listing)
    service._vault.delete_lock(item["name"])
    secret_item(service)
    assert service.list_items()["items"][0]["state"] == "TIME_REACHED"
    assert not service._item_failures


def test_slow_operation_keeps_its_result_until_it_is_collected(service):
    """Age counts from completion, so a long lock is never reported as a failure."""
    bridge = DesktopBridge(service)
    bridge._stop.set()
    bridge._reaper.join(5)
    try:
        future = Future()
        bridge._jobs["slow"] = _Job(future, RESULT_SECONDS)
        bridge._discard_uncollected(1000.0)
        bridge._discard_uncollected(5000.0)  # still running after more than an hour
        future.set_result({"ok": True, "data": {"name": "saved"}})
        bridge._discard_uncollected(5001.0)
        bridge._discard_uncollected(5001.0 + RESULT_SECONDS)
        assert bridge.poll("slow") == {"ok": True, "data": {"name": "saved"}}
        error = bridge.poll("slow")["error"]
        assert error["code"] == "RESULT_EXPIRED"
        assert "No data was changed" not in error["safety"]
    finally:
        bridge._close()


def test_plaintext_results_are_kept_for_less_time(service):
    bridge = DesktopBridge(service)
    try:
        token = service._secrets.put("synthetic", 60)
        job = bridge.submit("read_secret", {"token": token})["job_id"]
        assert bridge._jobs[job].keep_seconds == SECRET_RESULT_SECONDS
        assert SECRET_RESULT_SECONDS < RESULT_SECONDS
    finally:
        bridge._close()


def test_missing_recovery_folder_does_not_mark_the_item_damaged(service, tmp_path):
    source = tmp_path / "source.bin"
    source.write_bytes(b"synthetic file payload")
    selected = service.register_file(str(source))
    service.create_file_lock(
        "file", selected["token"], service.preview_time("duration", "1h")["token"]
    )
    item = service.list_items()["items"][0]
    service._dialogs.destination = str(tmp_path / "missing" / "out.bin")
    with pytest.raises(VaultOutputError) as exc:
        service.recover_file(item["id"])
    assert safe_problem(exc.value, "recover_file").code == "DESTINATION_UNAVAILABLE"
    assert service.get_item(item["id"])["state"] != "CORRUPTED"
    assert not service._item_failures


def test_busy_vault_is_reported_as_busy(service, monkeypatch):
    preview = service.preview_time("duration", "10m")
    monkeypatch.setattr(Vault, "LOCK_TIMEOUT_SECONDS", 0.1)
    other = Vault(str(service._vault.file_path))
    with other._exclusive_lock(), pytest.raises(VaultBusyError):
        service.create_secret_lock("note", "synthetic", preview["token"])


def test_passed_sealing_deadline_is_not_reported_as_damage(service, monkeypatch):
    monkeypatch.setattr(DrandClient, "get_latest_round", lambda: {"round": 999})
    preview = service.preview_time("duration", "10m")
    with pytest.raises(VaultDeadlineError):
        service.create_secret_lock("note", "synthetic", preview["token"])
    assert not service.list_items()["items"]


def test_exact_time_is_measured_after_slow_encryption(service, tmp_path, monkeypatch):
    now = [1_800_000_000.0]
    asked = []
    monkeypatch.setattr("gods_hands.vault_logic.time.time", lambda: now[0])
    service._clock = lambda: now[0]
    criteria = DrandClient.get_lock_criteria

    def record(seconds):
        asked.append(seconds)
        return criteria(seconds)

    monkeypatch.setattr(DrandClient, "get_lock_criteria", record)
    encrypt = service._vault._stream_encrypt_file

    def slow(*args):
        now[0] += 100
        return encrypt(*args)

    monkeypatch.setattr(service._vault, "_stream_encrypt_file", slow)
    source = tmp_path / "large.bin"
    source.write_bytes(b"synthetic")
    when = datetime.fromtimestamp(now[0] + 3600, timezone.utc).isoformat()
    for name, kind, value in [("exact", "exact", when), ("for", "duration", "1h")]:
        selected = service.register_file(str(source))
        token = service.preview_time(kind, value)["token"]
        service.create_file_lock(name, selected["token"], token)
    assert asked == [3500, 3600]


def test_exact_time_that_passes_during_encryption_still_locks():
    assert Vault._lock_seconds(1.0, 5.0) == 1.0
    assert Vault._lock_seconds(1.0, None) == 86_400
