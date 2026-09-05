"""Install the built wheel in a fresh venv and run it outside the checkout."""

import os
import pathlib
import subprocess
import tempfile
import venv


def main():
    root = pathlib.Path(__file__).resolve().parents[1]
    wheels = list((root / "dist").glob("*.whl"))
    if len(wheels) != 1:
        raise SystemExit("Expected one wheel")
    with tempfile.TemporaryDirectory(prefix="gods-hands-wheel-") as directory:
        work = pathlib.Path(directory)
        venv.EnvBuilder(with_pip=True).create(work / "env")
        binaries = work / "env" / ("Scripts" if os.name == "nt" else "bin")
        python = binaries / ("python.exe" if os.name == "nt" else "python")
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        for args in [
            [str(python), "-m", "pip", "install", str(wheels[0])],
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
        ]:
            subprocess.run(args, cwd=work, env=env, check=True, timeout=180)
    print("Clean wheel installation and entry points verified.")


if __name__ == "__main__":
    main()
