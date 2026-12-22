# Desktop setup and use

The GUI is an alpha addition to the CLI. An independent security audit is still pending. Keep separate backups of anything irreplaceable. This interface does not strengthen the underlying timelock guarantees.

## Install and launch

Use Python 3.10–3.15 and an activated virtual environment. From a checkout or extracted source distribution:

```sh
python -m pip install ".[gui]"
gods-hands-gui
python -m gods_hands.gui --vault "/path/to/local/vault.json"
```

For a locally built wheel, install that wheel with its `gui` extra. Desktop assets are inside the Python package, so launching an installed package does not need this checkout, npm, a development server or an internet UI. Creating a new lock and initially obtaining release material still require verified Quicknet relay access.

Platform prerequisites follow the [pywebview installation guide](https://pywebview.flowrl.com/guide/installation.html):

- Windows: WebView2 Runtime and pywebview's Python/.NET bridge dependencies. The launcher requests Edge Chromium; it does not fall back to the old Internet Explorer engine.
- macOS: the system WebKit renderer with pywebview's Cocoa dependencies.
- Linux: a GTK/WebKit or Qt web view that Python can see. A normal virtual environment hides the system's GTK, so choose one of these:
  - GTK, small, uses system packages. On Debian or Ubuntu install `python3-venv`, `python3-gi` and `gir1.2-webkit2-4.1`, create the environment with `python3 -m venv --system-site-packages .venv`, then install `".[gui]"`.
  - Qt, about 600 MB, needs no system packages on a typical desktop. In a normal environment install `".[gui-qt]"`.

Package installation alone does not prove a usable native renderer exists. There are no bundled standalone executables or signed installers yet. The automated tests cover the interface in a browser and the native window's code with stand-ins. File dialogs, file dropping, the clipboard and screen readers have not been tested by hand on every system.

## Use

The Vault is the main screen. Click a row for details, or double-click/press Enter to reveal or recover an item whose availability Python has verified. For a locked item, Enter opens details. A local countdown reaching zero only means **Time reached**. Use **Check again** to obtain verified material; network outages never bypass verification. Existing schema-7 soft locks are explicitly labelled legacy local-timer entries.

Create a lock with Ctrl/Cmd+N. Choose Secret or File; file picking and dropping use the native host. Source files are not deleted or modified. Dropping a file may not work with the GTK web view on Linux; use Choose file there. Choose 10 minutes, 1 hour, Tonight (20:00), Tomorrow (09:00), 3 days, 1 week, a duration such as `2h`, or an exact local date/time. Tonight advances to the following evening if 20:00 has already passed. Nonexistent daylight-saving local times are rejected; for a repeated hour, the platform date parser chooses the earlier occurrence, shown with its resolved timezone in the summary.

Review the name, content type and available-after estimate before confirming. The backend adds its sealing margin and chooses the authoritative round. A duration starts from the actual lock operation, while an exact time stays fixed however long encryption takes; the final time is shown after sealing. A review expires after one minute and must be refreshed. No fake progress percentages are shown.

Text views begin hidden. Show/Hide affects only the visible field; an expiring Python capability permits another deliberate Show/Copy until the view expires. Dismissal, expiry and focus loss revoke it. Copying is never automatic and clipboard contents are not automatically cleared. Clipboard managers, history, sync, accessibility tools, screen capture and an administrator may retain plaintext. Python, JavaScript and native runtimes cannot guarantee memory erasure or prevent privileged crash dumps.

File recovery opens a native save dialog and retains the encrypted vault copy. An existing destination is rejected even if the native dialog offers an overwrite confirmation. Pick a new filename. Deletion is a separate named confirmation and removes the local encrypted record/payload; there is no undelete or anti-deletion guarantee.

## Keyboard and settings

Ctrl/Cmd+K opens commands; `/` focuses search. Use arrows/Home/End in the list, Enter for the primary action, Shift+F10 for a row's context menu, and Esc to close. A dialog you have typed into asks for a second Esc or outside click before it discards your input. Ctrl/Cmd+, opens settings. The palette includes creating either lock type, searching, showing ready/all items, refresh, settings and compact density.

The interface uses graphite surfaces with one blued-steel accent for selection and focus. Status color appears only on states that ask for action: Ready, Time reached or Waiting, and errors. A small watch dial shows times wherever they are set: the empty vault, the review step and the release block in the item panel. Dark is the default; Settings also offers System and Light themes. The filter chips above the list (All, Locked, Ready, Secrets, Files) apply in one click.

Theme, density, sort direction/key, filter and reveal expiry are the only persisted desktop preferences. They are saved beside the vault in `desktop-preferences.json`; names, search queries, file selections and secrets are not stored there. Settings exposes a local vault path and an explicit Quicknet diagnostic check. No automatic relay polling or activity database is added.

## Architecture and maintenance

See [ARCHITECTURE.md](ARCHITECTURE.md) for how the interface talks to the vault, and [CONTRIBUTING.md](../CONTRIBUTING.md) for build/test commands. No cryptographic code lives in the frontend. The renderer has no network access, remote fonts, telemetry or arbitrary filesystem API. CSP permits pywebview's native RPC delivery mechanism but no external scripts; navigating away revokes the application bridge.

Keep active vaults on supported local filesystems, outside cloud-sync folders. Existing schema compatibility, device metadata checks, atomic writes, sealing deadlines and no-overwrite recovery still come from the original Python implementation.
