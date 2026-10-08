"""CLI contracts: exit status, secret handling, filesystem output and launchers."""

import io
import runpy
import sys
from pathlib import Path

import pytest

from gods_hands import cli
from gods_hands.vault_logic import VaultError, VaultLockedError, VaultOfflineError


class FakeVault:
    def __init__(self, file_path=None):
        self.items = [
            {
                "name": "note",
                "mode": "tlock",
                "type": "text",
                "target_round": 10,
                "time_remaining": 60,
            }
        ]

    def get_all_locks(self):
        return self.items

    def lock(self, *args, **kwargs):
        return {
            "name": "note",
            "mode": "tlock",
            "target_round": 10,
            "unlock_timestamp": 2000,
        }

    lock_large = lock

    def reveal(self, name):
        return {"secret": "private content"}

    def reveal_to_file(self, name, output):
        self.output = output

    def delete_lock(self, name):
        return name == "note"


@pytest.fixture
def fake(monkeypatch):
    obj = FakeVault()
    monkeypatch.setattr(cli, "vault", obj)
    monkeypatch.setattr(cli, "Vault", lambda **kwargs: obj)
    monkeypatch.setattr(cli.sys, "stdin", io.StringIO("secret\n"))
    return obj


@pytest.mark.parametrize(
    "seconds,expected",
    [(0, "DUE"), (1, "1s"), (61, "1m 1s"), (301, "5m"), (3600, "1h"), (86400, "1d")],
)
def test_duration_display(seconds, expected):
    assert cli.format_time(seconds) == expected


@pytest.mark.parametrize(
    "argv",
    [
        ["list"],
        ["lock", "note", "1", "--stdin"],
        ["lock-file", "note", "source", "1"],
        ["unlock", "note"],
        ["delete", "note"],
    ],
)
def test_successful_commands(fake, argv):
    assert cli.main(argv) == 0


@pytest.mark.parametrize(
    "command,method",
    [
        ("list", "get_all_locks"),
        ("lock", "lock"),
        ("lock-file", "lock_large"),
        ("unlock", "reveal"),
        ("delete", "delete_lock"),
    ],
)
@pytest.mark.parametrize(
    "error",
    [VaultError("bad data"), OSError("disk error"), VaultOfflineError("network down")],
)
def test_command_errors_never_escape(fake, command, method, error, monkeypatch, capsys):
    def fail(*a, **k):
        raise error

    monkeypatch.setattr(fake, method, fail)
    args = {
        "list": [],
        "lock": ["note", "1", "--stdin"],
        "lock-file": ["note", "src", "1"],
        "unlock": ["note"],
        "delete": ["note"],
    }
    result = cli.main([command, *args[command]])
    assert result == (
        4
        if isinstance(error, VaultOfflineError)
        and command in {"lock", "lock-file", "unlock"}
        else 1
    )
    assert "secret" not in capsys.readouterr().err


@pytest.mark.parametrize("round_number", [None, 1000])
def test_locked_exit_code(fake, monkeypatch, round_number):
    def fail(*a):
        raise VaultLockedError("waiting", 10, round_number)

    monkeypatch.setattr(fake, "reveal", fail)
    assert cli.main(["unlock", "note"]) == 3


def test_list_empty_and_legacy(fake):
    fake.items = []
    assert cli.main(["list"]) == 0
    fake.items = [
        {"name": "old", "mode": "simple", "type": "text", "time_remaining": 0}
    ]
    assert cli.main(["list"]) == 0


def test_file_output_selection(fake, tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    fake.items = [{"name": "file", "type": "large_file", "filename": "report.txt"}]
    assert cli.main(["unlock", "file"]) == 0
    assert fake.output == tmp_path / "Downloads" / "report.txt"
    fake.output.write_text("existing", encoding="utf-8")
    assert cli.main(["unlock", "file"]) == 0
    assert fake.output.name == "report (1).txt"
    assert cli.main(["unlock", "file", "--output", str(tmp_path / "explicit")]) == 0
    assert fake.output == tmp_path / "explicit"


def test_missing_entry_and_empty_input(fake, monkeypatch):
    assert cli.main(["unlock", "missing"]) == 1
    assert cli.main(["delete", "missing"]) == 1
    monkeypatch.setattr(cli.sys, "stdin", io.StringIO())
    assert cli.main(["lock", "note", "1", "--stdin"]) == 1


@pytest.mark.parametrize(
    "exception", [KeyboardInterrupt(), EOFError(), OSError("denied")]
)
def test_constructor_and_prompt_errors(monkeypatch, exception):
    def fail(**kwargs):
        raise exception

    monkeypatch.setattr(cli, "Vault", fail)
    assert cli.main(["--vault", "test.json", "list"]) == 1


def test_safe_print_on_ascii_terminal():
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="ascii", newline="\n")
    cli._safe_print("café", file=stream)
    stream.flush()
    assert raw.getvalue() == b"caf\\xe9\n"


def test_module_entry_and_version(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["gods-hands", "--version"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("gods_hands", run_name="__main__")
    assert exc.value.code == 0
    assert "2.0.0" in capsys.readouterr().out


def test_lazy_vault_creation(fake, monkeypatch):
    monkeypatch.setattr(cli, "vault", None)
    assert cli._get_vault() is fake


@pytest.mark.parametrize("flag", ["--permanent", "--soft"])
def test_removed_options_are_rejected(flag):
    with pytest.raises(SystemExit) as exc:
        cli.build_parser().parse_args(["lock", "note", "1", flag])
    assert exc.value.code == 2


class Terminal(io.StringIO):
    def isatty(self):
        return True


@pytest.fixture
def terminal(fake, monkeypatch):
    """An interactive session whose answers are recorded and scripted."""
    session = {"prompts": [], "answer": ""}
    monkeypatch.setattr(cli.sys, "stdin", Terminal())

    def answer(prompt):
        session["prompts"].append(prompt)
        if isinstance(session["answer"], BaseException):
            raise session["answer"]
        return session["answer"]

    monkeypatch.setattr("builtins.input", answer)
    return session


@pytest.mark.parametrize("answer", ["", "n", "no", "maybe"])
def test_delete_at_a_terminal_cancels_unless_confirmed(fake, terminal, answer, capsys):
    terminal["answer"] = answer
    fake.delete_lock = lambda name: pytest.fail("deleted without confirmation")
    assert cli.main(["delete", "note"]) == 0
    assert "Deletion cancelled" in capsys.readouterr().out


@pytest.mark.parametrize("answer", ["y", "YES"])
def test_delete_at_a_terminal_proceeds_when_confirmed(fake, terminal, answer, capsys):
    terminal["answer"] = answer
    assert cli.main(["delete", "note"]) == 0
    assert "SUCCESS: removed entry 'note'" in capsys.readouterr().out


@pytest.mark.parametrize("flag", ["-y", "--yes", "-f", "--force"])
def test_delete_confirmation_flags_skip_the_prompt(fake, terminal, flag):
    assert cli.main(["delete", "note", flag]) == 0
    assert terminal["prompts"] == []


def test_lock_file_wipe_prompt_cancels_without_locking(fake, terminal, capsys):
    terminal["answer"] = "n"
    fake.lock_large = lambda *a, **k: pytest.fail("locked after cancellation")
    assert cli.main(["lock-file", "note", "source.pdf", "10", "--shred"]) == 0
    assert "best effort" in terminal["prompts"][0]
    assert "Locking cancelled" in capsys.readouterr().out


@pytest.mark.parametrize(
    "argv", [["delete", "note"], ["lock-file", "note", "source.pdf", "10", "--shred"]]
)
@pytest.mark.parametrize("interrupt", [EOFError(), KeyboardInterrupt()])
def test_interrupted_confirmation_changes_nothing(
    fake, terminal, argv, interrupt, capsys
):
    terminal["answer"] = interrupt
    fake.delete_lock = lambda name: pytest.fail("deleted after an interrupted prompt")
    fake.lock_large = lambda *a, **k: pytest.fail("locked after an interrupted prompt")
    assert cli.main(argv) == 1
    assert "cancelled" in capsys.readouterr().err


@pytest.mark.parametrize("flags", [["--shred", "-y"], ["--wipe-source", "--yes"]])
def test_lock_file_wipe_with_yes_skips_prompt(fake, terminal, flags, capsys):
    calls = []
    fake.lock_large = lambda *a, **k: calls.append(k) or FakeVault.lock(fake)
    assert cli.main(["lock-file", "note", "source.pdf", "10", *flags]) == 0
    assert terminal["prompts"] == []
    assert calls == [{"wipe_source": True}]
    assert "wiped the source file" in capsys.readouterr().out
