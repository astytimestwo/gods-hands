"""Build with setuptools commands in-process and keep all output in the workspace.

Use the normal PEP 517 build frontend for releases. This diagnostic alternative
avoids frontend-created owner-only temporary directories in restricted Windows
environments; it does not alter package contents, dependencies or permissions.
"""

from __future__ import annotations

import os
import uuid
from pathlib import Path

from setuptools import setup


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    output = root / "_audit_tmp" / ("gui-package-" + uuid.uuid4().hex[:10])
    output.mkdir(parents=True)
    for key in ("TEMP", "TMP", "TMPDIR"):
        os.environ[key] = str(output)
    os.chdir(root)
    setup(
        script_args=[
            "build",
            "--build-base",
            str(output / "build"),
            "sdist",
            "--dist-dir",
            str(output / "dist"),
            "bdist_wheel",
            "--dist-dir",
            str(output / "dist"),
            "--bdist-dir",
            str(output / "wheel-staging"),
        ]
    )
    print(f"Diagnostic distributions: {output / 'dist'}")


if __name__ == "__main__":
    main()
