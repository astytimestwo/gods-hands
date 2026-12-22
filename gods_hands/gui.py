"""Native desktop entry point with local assets and a restricted Python bridge."""

from __future__ import annotations

import argparse
import contextlib
import json
import logging
import secrets
import sys
import threading
from importlib.resources import files
from pathlib import Path
from typing import Any

from .gui_bridge import DesktopBridge
from .gui_service import ApplicationService, safe_problem
from .vault_logic import Vault


def render_html() -> str:
    """No URL/server is needed: the installed package supplies all UI content."""
    assets = files("gods_hands").joinpath("desktop_assets")
    script = assets.joinpath("app.js").read_text(encoding="utf-8")
    style = assets.joinpath("app.css").read_text(encoding="utf-8")
    nonce = secrets.token_urlsafe(24)
    # pywebview's trusted native RPC implementation uses eval to deliver results.
    # No remote script/style/font/network source is allowed; renderer data is text.
    policy = (
        "default-src 'none'; base-uri 'none'; object-src 'none'; form-action 'none'; "
        "connect-src 'none'; img-src data:; "
        f"script-src 'nonce-{nonce}' 'unsafe-eval'; style-src 'nonce-{nonce}'"
    )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<meta http-equiv="Content-Security-Policy" content="{policy}">'
        '<meta name="color-scheme" content="dark light"><title>God’s Hands</title>'
        f'<style nonce="{nonce}">{style}</style></head><body>'
        '<div id="app"><p class="startup" role="status">Opening your local vault…</p></div>'
        f'<script nonce="{nonce}">{script}</script></body></html>'
    )


class _Dialogs:
    def __init__(self, webview: Any):
        self._webview = webview
        self.window: Any = None

    def choose_file(self) -> str | None:
        selected = self.window.create_file_dialog(
            self._webview.FileDialog.OPEN, allow_multiple=False
        )
        return str(selected[0]) if selected else None

    def save_file(self, filename: str) -> str | None:
        # Only a basename is supplied by the service. Backend no-overwrite still wins.
        selected = self.window.create_file_dialog(
            self._webview.FileDialog.SAVE, save_filename=Path(filename).name
        )
        return str(selected[0]) if selected else None


def _missing_backend_help() -> str:
    """pywebview found no native toolkit; say how to add one."""
    if sys.platform != "linux":
        return (
            "Desktop could not start: its system web view is missing. "
            'Run: python -m pip install --force-reinstall ".[gui]"'
        )
    return (
        "Desktop could not start: this Python environment has no GTK or Qt web view.\n"
        'Either install Qt into it:  python -m pip install ".[gui-qt]"\n'
        "or use the system GTK: install python3-gi and gir1.2-webkit2-4.1, then\n"
        "recreate the environment with:  python3 -m venv --system-site-packages .venv"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gods-hands-gui", description="God’s Hands desktop vault (alpha)"
    )
    parser.add_argument("--vault", metavar="PATH", help="Open a specific local vault")
    args = parser.parse_args(argv)
    try:
        import webview
    except ImportError:
        print(
            'Desktop support is not installed. Run: python -m pip install ".[gui]"',
            file=sys.stderr,
        )
        return 1
    bridge: DesktopBridge | None = None
    try:
        # No pywebview debug/traceback logging: a bridge/framework fault must not
        # accidentally record serialized results or paths. UI errors are sanitized.
        logging.getLogger("pywebview").disabled = True
        webview.settings["ALLOW_DOWNLOADS"] = False
        webview.settings["ALLOW_FILE_URLS"] = False
        webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = False
        webview.settings["OPEN_DEVTOOLS_IN_DEBUG"] = False
        webview.settings["REMOTE_DEBUGGING_PORT"] = None
        dialogs = _Dialogs(webview)
        service = ApplicationService(Vault(args.vault), dialogs)
        bridge = DesktopBridge(service)
        window: Any = webview.create_window(
            "God’s Hands",
            html=render_html(),
            js_api=bridge,
            width=1100,
            height=740,
            min_size=(900, 600),
            text_select=True,
            background_color="#141415",
            zoomable=False,
        )
        dialogs.window = window
        loads = 0

        def before_load() -> None:
            nonlocal loads
            loads += 1
            if loads > 1:
                # Revoke before pywebview exposes its bridge to a navigated page.
                bridge._revoke()

        def dropped(event: dict[str, Any]) -> None:
            if loads != 1:
                return
            try:
                message: dict[str, Any]
                candidates = event.get("dataTransfer", {}).get("files", [])
                if len(candidates) != 1 or "pywebviewFullPath" not in candidates[0]:
                    message = {"error": "Drop one local file, or use Choose file."}
                else:
                    message = {
                        "file": service.register_file(
                            candidates[0]["pywebviewFullPath"]
                        )
                    }
                window.run_js(
                    "window.dispatchEvent(new CustomEvent('gh-file-selected', {detail:"
                    + json.dumps(message)
                    + "}));"
                )
            except Exception:  # noqa: BLE001 - native input boundary; redact paths
                window.run_js(
                    "window.dispatchEvent(new CustomEvent('gh-file-selected', {detail:{error:'Select the file again using Choose file.'}}));"
                )

        def loaded() -> None:
            if loads != 1:
                return
            from webview.dom import DOMEventHandler

            window.dom.document.events.drop += DOMEventHandler(
                dropped, prevent_default=True
            )

        def warn_running() -> None:
            # Only a notice: if it cannot be shown, the window still stays open.
            with contextlib.suppress(Exception):
                window.run_js(
                    "window.dispatchEvent(new CustomEvent('gh-operation-running'));"
                )

        def closing() -> bool:
            if bridge._busy():
                # This runs on the native UI thread, which run_js waits for:
                # calling it here would freeze the window for good.
                threading.Thread(target=warn_running, daemon=True).start()
                return False
            bridge._close()
            return True

        window.events.before_load += before_load
        window.events.loaded += loaded
        window.events.closing += closing
        window.events.closed += bridge._close
        webview.start(
            debug=False,
            http_server=False,
            private_mode=True,
            gui="edgechromium" if sys.platform == "win32" else None,
        )
        return 0
    except Exception as exc:  # noqa: BLE001 - never expose a secret-bearing traceback
        # Raised before any window exists; its fixed text names the toolkits only.
        if type(exc).__name__ == "WebViewException" and "You must have" in str(exc):
            print(_missing_backend_help(), file=sys.stderr)
            return 1
        failure = safe_problem(exc, "desktop_start")
        print(
            f"Desktop could not start. {failure.title}. Diagnostic: {failure.code}",
            file=sys.stderr,
        )
        return 1
    finally:
        # Also clear capabilities if asset loading, window creation or startup fails.
        if bridge is not None:
            bridge._close()


if __name__ == "__main__":
    raise SystemExit(main())
