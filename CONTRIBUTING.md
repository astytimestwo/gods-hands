# Contributing

Use Python 3.10–3.15 and install `python -m pip install -e ".[dev,security]"` in a virtual environment.

```sh
python -m ruff check gods_hands tests scripts cli.py
python -m ruff format --check gods_hands tests scripts cli.py
python -m mypy gods_hands
python -m pytest -q --cov=gods_hands --cov-report=term-missing --cov-fail-under=90
python -m bandit -q -r gods_hands
python -m pip_audit -r requirements.txt --progress-spinner off
python -m build
python -m twine check dist/*
python scripts/check_package.py
git diff --check
```

Tests use synthetic payloads and published Quicknet vectors without relay access by default. The separate manual/scheduled live smoke test uses a temporary vault. Never test against personal vaults. Run checks with permission to create temporary files; fixture setup failures are not passing results.

Modules named `tests/test_vault*.py` receive the offline relay fixture from `tests/conftest.py` automatically. Other modules must stub `DrandClient` themselves, as `tests/test_gui_service.py` does. To prove a change stays offline, run the suite with `HTTPS_PROXY=http://127.0.0.1:9`; any relay access then fails.

## Desktop development

The CLI-only installation stays supported. Use `python -m pip install -e ".[dev,gui]"` for native desktop development. See [GUI.md](docs/GUI.md) for platform prerequisites, architecture and privacy boundaries.

The frontend has no runtime npm dependencies. Use Node 24 (24.14.1 or newer): it provides the bundled TypeScript syntax transform, which Node 26 removed. Edit `ui/src`, then rebuild the committed package assets:

```sh
cd ui
npm run build
npm run build:check
npm run test:unit
npm ci --ignore-scripts
npm run typecheck
npx playwright install chromium
npm run test:browser
```

Instead of downloading Playwright's Chromium, Windows contributors can run the browser suite on the installed Edge, which is also the WebView2 engine the desktop app uses: set `GH_BROWSER_CHANNEL=msedge` (PowerShell: `$env:GH_BROWSER_CHANNEL = "msedge"`) before `npm run test:browser`.

`build` validates/transforms syntax, not TypeScript types. `test:unit` is dependency-free and does not start a browser; `test:browser` uses a synthetic native-service fixture and must never load a personal vault. It writes screenshots only to the ignored `_audit_tmp/gui-browser` directory. Use `GH_PYTHON` for the Python executable when a local `.venv` is absent. Native dialogs, file dropping, clipboard behavior and accessibility still require OS-level acceptance checks.

The committed npm lockfile pins frontend test tooling; no npm packages ship in the GUI wheel. `python scripts/wheel_smoke.py --dist dist --gui` checks a fresh CLI-only installation, then the GUI extra, entry points and packaged resources outside the checkout. It uses an empty temporary vault and does not launch a native window.

On Windows sandboxes where pytest's owner-only temporary-directory ACL excludes the sandbox token, `python scripts/test_workspace.py -q --cov=gods_hands --cov-report=term-missing --cov-fail-under=90` supplies inherited-ACL fixture directories within `_audit_tmp`. It does not patch application permissions or suppress tests; production-created paths still exercise normal filesystem protections. Do not use elevated commands to bypass an environment's restrictions.

If the PEP 517 build frontend is blocked by the same temporary-directory issue, `python scripts/build_workspace.py` exercises setuptools' distribution commands in-process. It prints an isolated `_audit_tmp/gui-package-…/dist` directory; use that path with `python scripts/check_package.py --dist PATH` and `python -m twine check PATH/*`. This is a diagnostic build, not a replacement for the normal clean release build and installation checks.

Keep runtime pins in requirements.txt and pyproject.toml synchronized. Document security implications and add meaningful regression tests. Do not suppress findings just to pass CI.

Never commit keys, personal files, vaults, local models, environments or test artifacts. Report security defects privately through SECURITY.md. Contributions are GPL-3.0-only.
