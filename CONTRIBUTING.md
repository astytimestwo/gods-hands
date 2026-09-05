# Contributing

Use Python 3.10–3.14 and install `python -m pip install -e ".[dev,security]"` in a virtual environment.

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

Keep runtime pins in requirements.txt and pyproject.toml synchronized. Document security implications and add meaningful regression tests. Do not suppress findings just to pass CI.

Never commit keys, personal files, vaults, local models, environments or test artifacts. Report security defects privately through SECURITY.md. Contributions are GPL-3.0-only.
