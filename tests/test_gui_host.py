"""Host wiring with a fake native adapter, not a real OS/webview acceptance test."""

import json
import re
import sys
import threading
import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from gods_hands import gui


class Event:
    def __init__(self):
        self.handlers = []

    def __iadd__(self, handler):
        self.handlers.append(handler)
        return self

    def fire(self, *args):
        return [handler(*args) for handler in self.handlers]


@pytest.fixture
def native(monkeypatch):
    """Test our host configuration without importing or starting an actual webview."""
    events = SimpleNamespace(
        before_load=Event(), loaded=Event(), closing=Event(), closed=Event()
    )
    window = SimpleNamespace(
        events=events,
        dom=SimpleNamespace(
            document=SimpleNamespace(events=SimpleNamespace(drop=Event()))
        ),
        run_js=Mock(),
        create_file_dialog=Mock(return_value=None),
    )
    adapter = SimpleNamespace(
        settings={},
        FileDialog=SimpleNamespace(OPEN="open", SAVE="save"),
        create_window=Mock(return_value=window),
        start=Mock(),
    )
    service = Mock()
    bridge = Mock()
    bridge._busy.return_value = False
    monkeypatch.setitem(sys.modules, "webview", adapter)
    monkeypatch.setitem(
        sys.modules,
        "webview.dom",
        SimpleNamespace(DOMEventHandler=lambda handler, **options: handler),
    )
    monkeypatch.setattr(gui, "Vault", Mock())
    monkeypatch.setattr(gui, "ApplicationService", Mock(return_value=service))
    monkeypatch.setattr(gui, "DesktopBridge", Mock(return_value=bridge))
    monkeypatch.setattr(gui.logging.getLogger("pywebview"), "disabled", False)
    return SimpleNamespace(
        adapter=adapter, window=window, service=service, bridge=bridge
    )


def test_installed_html_is_local_nonce_bound_and_has_no_fixture_data():
    html = gui.render_html()
    nonces = re.findall(r'nonce="([A-Za-z0-9_-]+)"', html)
    assert len(nonces) == 2 and nonces[0] == nonces[1]
    assert nonces[0] not in gui.render_html()  # fresh nonce per launch
    assert f"script-src 'nonce-{nonces[0]}' 'unsafe-eval'" in html
    for directive in (
        "default-src 'none'",
        "connect-src 'none'",
        "form-action 'none'",
        "object-src 'none'",
        "base-uri 'none'",
    ):
        assert directive in html
    assert "<script src=" not in html
    assert "<link " not in html
    assert html.count("<script nonce=") == 1
    assert html.count("</script>") == 1
    for forbidden in (
        "synthetic-private-payload",
        "mockService",
        "__fixture",
        "sourceMappingURL",
    ):
        assert forbidden not in html


def test_native_file_dialogs_only_pass_basename(native, tmp_path):
    dialogs = gui._Dialogs(native.adapter)
    dialogs.window = native.window
    assert dialogs.choose_file() is None
    assert dialogs.save_file("output.bin") is None
    selected = str(tmp_path / "chosen.bin")
    native.window.create_file_dialog.return_value = (selected,)
    assert dialogs.choose_file() == selected
    native.window.create_file_dialog.assert_called_with("open", allow_multiple=False)
    assert dialogs.save_file(str(tmp_path / "nested" / "output.bin")) == selected
    native.window.create_file_dialog.assert_called_with(
        "save", save_filename="output.bin"
    )


@pytest.mark.parametrize("platform", ["win32", "darwin", "linux"])
def test_host_has_no_server_debug_downloads_or_file_urls(native, monkeypatch, platform):
    monkeypatch.setattr(gui.sys, "platform", platform)
    assert gui.main(["--vault", "synthetic-vault.json"]) == 0
    gui.Vault.assert_called_once_with("synthetic-vault.json")
    options = native.adapter.create_window.call_args.kwargs
    assert options["js_api"] is native.bridge
    assert options["min_size"] == (900, 600)
    assert "url" not in options
    assert options["html"].startswith("<!doctype html>")
    assert native.adapter.settings == {
        "ALLOW_DOWNLOADS": False,
        "ALLOW_FILE_URLS": False,
        "OPEN_EXTERNAL_LINKS_IN_BROWSER": False,
        "OPEN_DEVTOOLS_IN_DEBUG": False,
        "REMOTE_DEBUGGING_PORT": None,
    }
    native.adapter.start.assert_called_once_with(
        debug=False,
        http_server=False,
        private_mode=True,
        gui="edgechromium" if platform == "win32" else None,
    )
    native.bridge._close.assert_called_once()


def test_navigation_revokes_before_bridge_injection_and_ignores_later_drops(native):
    def start(**kwargs):
        events = native.window.events
        events.before_load.fire()
        events.loaded.fire()
        drop = native.window.dom.document.events.drop
        assert len(drop.handlers) == 1
        events.before_load.fire()
        native.bridge._revoke.assert_called_once()
        events.loaded.fire()
        assert len(drop.handlers) == 1
        drop.fire({"dataTransfer": {"files": [{"pywebviewFullPath": "untrusted"}]}})
        native.service.register_file.assert_not_called()

    native.adapter.start.side_effect = start
    assert gui.main([]) == 0


def test_drop_only_returns_opaque_file_metadata_and_redacts_failures(native):
    def start(**kwargs):
        native.window.events.before_load.fire()
        native.window.events.loaded.fire()
        drop = native.window.dom.document.events.drop
        for event in ({}, {"dataTransfer": {"files": [{"name": "no native path"}]}}):
            drop.fire(event)
            assert "Drop one local file" in native.window.run_js.call_args.args[0]
        metadata = {"token": "opaque", "filename": "demo.txt", "size": 12}
        native.service.register_file.return_value = metadata
        drop.fire({"dataTransfer": {"files": [{"pywebviewFullPath": "private-path"}]}})
        native.service.register_file.assert_called_once_with("private-path")
        emitted = native.window.run_js.call_args.args[0]
        assert json.dumps({"file": metadata}) in emitted
        assert "private-path" not in emitted
        native.service.register_file.side_effect = OSError("sensitive-path")
        drop.fire({"dataTransfer": {"files": [{"pywebviewFullPath": "private-path"}]}})
        assert "sensitive-path" not in native.window.run_js.call_args.args[0]
        assert "Select the file again" in native.window.run_js.call_args.args[0]

    native.adapter.start.side_effect = start
    assert gui.main([]) == 0


def test_window_close_waits_for_active_write_then_clears_capabilities(native):
    shown = threading.Event()
    native.window.run_js.side_effect = lambda script: shown.set()

    def start(**kwargs):
        native.bridge._busy.return_value = True
        assert native.window.events.closing.fire() == [False]
        native.bridge._close.assert_not_called()
        assert shown.wait(5)
        assert "gh-operation-running" in native.window.run_js.call_args.args[0]
        native.bridge._busy.return_value = False
        assert native.window.events.closing.fire() == [True]
        native.bridge._close.assert_called_once()
        native.window.events.closed.fire()

    native.adapter.start.side_effect = start
    assert gui.main([]) == 0
    assert native.bridge._close.call_count == 3  # closing, closed, main's finally


def test_closing_while_busy_never_waits_on_the_ui_thread(native):
    """run_js waits for the UI thread that runs this handler, so it must not block."""
    ui_answers = threading.Event()
    callers = []

    def run_js(script):
        callers.append(threading.current_thread())
        ui_answers.wait(10)
        raise RuntimeError("the window has gone")

    native.window.run_js.side_effect = run_js

    def start(**kwargs):
        native.bridge._busy.return_value = True
        began = time.monotonic()
        assert native.window.events.closing.fire() == [False]
        assert time.monotonic() - began < 5
        ui_answers.set()
        deadline = time.monotonic() + 5
        while not callers and time.monotonic() < deadline:
            time.sleep(0.01)
        assert callers and callers[0] is not threading.current_thread()

    native.adapter.start.side_effect = start
    assert gui.main([]) == 0


@pytest.mark.parametrize(
    "platform, expected",
    [("linux", ("[gui-qt]", "--system-site-packages")), ("darwin", ("[gui]",))],
)
def test_missing_native_toolkit_explains_how_to_add_one(
    native, monkeypatch, capsys, platform, expected
):
    class WebViewException(Exception):
        pass

    monkeypatch.setattr(gui.sys, "platform", platform)
    native.adapter.start.side_effect = WebViewException(
        "You must have either QT or GTK with Python extensions installed"
    )
    assert gui.main([]) == 1
    error = capsys.readouterr().err
    assert all(text in error for text in expected)
    assert "INTERNAL_ERROR" not in error
    native.bridge._close.assert_called_once()


@pytest.mark.parametrize("failure_point", ["create_window", "start"])
def test_startup_failure_cleans_up_without_logging_raw_exception(
    native, capsys, failure_point
):
    getattr(native.adapter, failure_point).side_effect = RuntimeError(
        "synthetic-secret"
    )
    assert gui.main([]) == 1
    native.bridge._close.assert_called_once()
    captured = capsys.readouterr()
    assert "Desktop could not start" in captured.err
    assert "synthetic-secret" not in captured.out + captured.err
    assert "Traceback" not in captured.err


def test_optional_webview_absence_keeps_cli_install_usable(monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "webview", None)
    assert gui.main([]) == 1
    assert 'python -m pip install ".[gui]"' in capsys.readouterr().err
