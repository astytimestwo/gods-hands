"""Check dependency pins and archive contents before release."""

import argparse
import ast
import pathlib
import tarfile
import zipfile


def main():
    root = pathlib.Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", type=pathlib.Path, default=root / "dist")
    args = parser.parse_args()
    text = (root / "pyproject.toml").read_text(encoding="utf-8")
    # Parse only the static dependency array; this also works on Python 3.10.
    deps = ast.literal_eval(
        text.split("dependencies = [", 1)[1].split("]", 1)[0].join(("[", "]"))
    )
    requirements = [
        line.strip()
        for line in (root / "requirements.txt").read_text().splitlines()
        if line.strip() and not line.startswith("#")
    ]
    if sorted(deps) != sorted(requirements):
        raise SystemExit("Runtime pins differ between metadata and requirements.txt")
    allowed_roots = {"gods_hands", "tests", "docs", "scripts", ".github", "ui"}
    allowed_files = {
        "README.md",
        "LICENSE",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "CHANGELOG.md",
        "pyproject.toml",
        "requirements.txt",
        "MANIFEST.in",
        "PKG-INFO",
        "setup.cfg",
        "cli.py",
        "run.sh",
        "run.bat",
        ".gitignore",
        ".gitattributes",
    }
    archives = list(args.dist.glob("*.whl")) + list(args.dist.glob("*.tar.gz"))
    if len(archives) != 2:
        raise SystemExit("Expected exactly one wheel and one source archive")
    for archive in archives:
        if archive.suffix == ".whl":
            with zipfile.ZipFile(archive) as package:
                names = package.namelist()
            for name in names:
                first = name.split("/")[0]
                if first != "gods_hands" and not first.endswith(".dist-info"):
                    raise SystemExit(f"Unexpected wheel member: {name}")
        else:
            with tarfile.open(archive) as package:
                names = [
                    "/".join(pathlib.PurePosixPath(m.name).parts[1:])
                    for m in package.getmembers()
                    if m.isfile()
                ]
            for name in names:
                first = name.split("/")[0]
                if (
                    first not in allowed_roots
                    and name not in allowed_files
                    and not first.endswith(".egg-info")
                ):
                    raise SystemExit(f"Unexpected source archive member: {name}")
        required = {
            "gods_hands/desktop_assets/app.js",
            "gods_hands/desktop_assets/app.css",
            "gods_hands/gui.py",
            "gods_hands/gui_service.py",
            "gods_hands/gui_bridge.py",
        }
        if archive.suffix != ".whl":
            required.update(
                {
                    "ui/build.mjs",
                    "ui/package.json",
                    "ui/package-lock.json",
                    "ui/src/app.ts",
                    "ui/tests/models.test.mjs",
                    "ui/tests/ui.test.mjs",
                }
            )
        if missing := required - set(names):
            raise SystemExit(f"Missing desktop distribution files: {sorted(missing)}")
        for name in names:
            if any(
                part
                in {
                    "unrelated_files",
                    ".venv",
                    "__pycache__",
                    "superpowers",
                    "node_modules",
                    ".npm-cache",
                    "_audit_tmp",
                    "test-results",
                    "playwright-report",
                }
                for part in pathlib.PurePosixPath(name).parts
            ) or name.endswith(
                (
                    ".enc",
                    ".gguf",
                    "vault.json",
                    "desktop-preferences.json",
                    "DESIGN-x.ai.md",
                )
            ):
                raise SystemExit(f"Private/generated file in distribution: {name}")
    print("Dependency pins and distribution contents verified.")


if __name__ == "__main__":
    main()
