"""Install the built wheel in a fresh venv and run it outside the checkout."""

import argparse
import os
import pathlib
import subprocess
import tempfile
import venv


def main():
    root = pathlib.Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", type=pathlib.Path, default=root / "dist")
    parser.add_argument(
        "--gui",
        action="store_true",
        help="Also validate the optional GUI installation without opening a native window",
    )
    args = parser.parse_args()
    wheels = list(args.dist.resolve().glob("*.whl"))
    if len(wheels) != 1:
        raise SystemExit("Expected one wheel")
    with tempfile.TemporaryDirectory(prefix="gods-hands-wheel-") as directory:
        work = pathlib.Path(directory).resolve()
        temporary_root = pathlib.Path(tempfile.gettempdir()).resolve()
        if not work.is_relative_to(temporary_root) or not work.name.startswith(
            "gods-hands-wheel-"
        ):
            raise RuntimeError("Unexpected smoke-test temporary directory")
        venv.EnvBuilder(with_pip=True).create(work / "env")
        binaries = work / "env" / ("Scripts" if os.name == "nt" else "bin")
        python = binaries / ("python.exe" if os.name == "nt" else "python")
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["PYTHONIOENCODING"] = "utf-8"
        install = [
            str(python),
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--cache-dir",
            str(work / "pip-cache"),
        ]
        commands = [
            [*install, str(wheels[0])],
            [str(python), "-m", "gods_hands", "--version"],
            [
                str(python),
                "-m",
                "gods_hands",
                "--vault",
                str(work / "vault.json"),
                "list",
            ],
            [
                str(binaries / ("gods-hands.exe" if os.name == "nt" else "gods-hands")),
                "--help",
            ],
        ]
        if args.gui:
            commands.extend(
                [
                    [
                        str(python),
                        "-I",
                        "-c",
                        "import importlib.util; assert importlib.util.find_spec('webview') is None; from gods_hands.gui import render_html; assert 'Content-Security-Policy' in render_html(); print('CLI-only install also contains local GUI assets.')",
                    ],
                    [str(python), "-m", "gods_hands.gui", "--help"],
                    [*install, str(wheels[0]) + "[gui]"],
                    [
                        str(python),
                        "-I",
                        "-c",
                        "import sys, pathlib, webview; import gods_hands.gui as gui; assert pathlib.Path(gui.__file__).resolve().is_relative_to(pathlib.Path(sys.prefix).resolve()); assert 'Opening your local vault' in gui.render_html(); print('Optional GUI imports and packaged assets verified in the clean environment; no native window launched.')",
                    ],
                    [
                        str(
                            binaries
                            / (
                                "gods-hands-gui.exe"
                                if os.name == "nt"
                                else "gods-hands-gui"
                            )
                        ),
                        "--help",
                    ],
                ]
            )
        for command in commands:
            subprocess.run(command, cwd=work, env=env, check=True, timeout=180)
    print(
        "Clean wheel installation and entry points verified. Temporary test environment removed."
    )


if __name__ == "__main__":
    main()
