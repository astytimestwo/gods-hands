"""Run pytest with inherited-ACL, workspace-only test fixture directories.

Python 3.13+ makes mkdir(mode=0o700) owner-only on Windows. Pytest's private
fixture-directory ACL can exclude a sandbox token even inside a writable repo.
These *fixture* directories inherit the workspace ACL instead. This does not
patch mkdir/chmod, change application permissions, or suppress permission tests.
Application-created files and subdirectories still use the real production code.
"""

from __future__ import annotations

import os
import re
import sys
import uuid
from pathlib import Path

import pytest


class WorkspaceTemps:
    def __init__(self, root: Path):
        self.root = root

    @pytest.fixture(scope="session")
    def tmp_path_factory(self):
        return self

    @pytest.fixture
    def tmp_path(self, request):
        return self.mktemp(request.node.name)

    def getbasetemp(self) -> Path:
        return self.root

    def mktemp(self, basename: str, numbered: bool = True) -> Path:
        safe = re.sub(r"[^a-zA-Z0-9_-]", "_", basename)[:60]
        path = self.root / (safe + ("-" + uuid.uuid4().hex[:10] if numbered else ""))
        if not path.resolve().is_relative_to(self.root):
            raise ValueError("Fixture path escaped the workspace run directory")
        path.mkdir()
        return path


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    directory = root / "_audit_tmp" / ("pytest-workspace-" + uuid.uuid4().hex[:10])
    directory.mkdir(parents=True)
    os.environ["TEMP"] = str(directory)
    os.environ["TMP"] = str(directory)
    os.environ["TMPDIR"] = str(directory)
    # Avoid writing Hypothesis state outside the checkout as well.
    os.environ["HYPOTHESIS_STORAGE_DIRECTORY"] = str(root / "_audit_tmp" / "hypothesis")
    os.chdir(root)
    sys.path.insert(0, str(root))
    return int(
        pytest.main(
            [*sys.argv[1:], "-p", "no:cacheprovider"],
            plugins=[WorkspaceTemps(directory)],
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
