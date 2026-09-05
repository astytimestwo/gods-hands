from io import StringIO

import pytest

from gods_hands import cli


class RecordingVault:
    def __init__(self):
        self.lock_calls = []

    def lock(self, name, secret, days):
        self.lock_calls.append(
            {
                "name": name,
                "secret": secret,
                "days": days,
            }
        )
        return {
            "name": name.strip(),
            "mode": "simple",
            "unlock_timestamp": 123.0,
            "target_round": None,
        }


def test_lock_parser_never_accepts_plaintext_as_a_positional_argument(capsys):
    parser = cli.build_parser()
    args = parser.parse_args(["lock", "private-note", "10"])

    assert args.name == "private-note"
    assert args.minutes == 10
    assert not hasattr(args, "secret")

    with pytest.raises(SystemExit):
        parser.parse_args(["lock", "private-note", "plaintext", "10"])
    capsys.readouterr()


@pytest.mark.parametrize(
    ("stream_text", "expected"),
    [
        ("secret\n", "secret"),
        ("secret\r\n", "secret"),
        ("line one\nline two\n", "line one\nline two"),
        ("intentional trailing space \n", "intentional trailing space "),
    ],
)
def test_stdin_secret_reader_removes_only_the_transport_newline(
    monkeypatch, stream_text, expected
):
    monkeypatch.setattr(cli.sys, "stdin", StringIO(stream_text))
    assert cli._read_secret(use_stdin=True) == expected


def test_hidden_prompt_is_used_when_stdin_flag_is_absent(monkeypatch):
    prompts = []

    def fake_getpass(prompt):
        prompts.append(prompt)
        return "prompted secret"

    monkeypatch.setattr(cli.getpass, "getpass", fake_getpass)
    assert cli._read_secret(use_stdin=False) == "prompted secret"
    assert prompts == ["Enter secret text to lock (hidden): "]


def test_cmd_lock_reads_stdin_without_echoing_plaintext(monkeypatch, capsys):
    fake_vault = RecordingVault()
    monkeypatch.setattr(cli, "vault", fake_vault)
    monkeypatch.setattr(cli.sys, "stdin", StringIO("extremely private value\n"))
    args = cli.build_parser().parse_args(["lock", "private-note", "4", "--stdin"])

    assert args.handler(args) == 0
    assert fake_vault.lock_calls == [
        {
            "name": "private-note",
            "secret": "extremely private value",
            "days": pytest.approx(4 / (24 * 60)),
        }
    ]
    captured = capsys.readouterr()
    assert "extremely private value" not in captured.out
    assert "extremely private value" not in captured.err


def test_cmd_lock_rejects_empty_stdin_before_calling_vault(monkeypatch, capsys):
    fake_vault = RecordingVault()
    monkeypatch.setattr(cli, "vault", fake_vault)
    monkeypatch.setattr(cli.sys, "stdin", StringIO("\n"))
    args = cli.build_parser().parse_args(["lock", "private-note", "4", "--stdin"])

    assert args.handler(args) == 1
    assert fake_vault.lock_calls == []
    assert "Secret text cannot be empty" in capsys.readouterr().err


def test_text_unlock_rejects_output_path_without_revealing(monkeypatch, capsys):
    class TextVault:
        def get_all_locks(self):
            return [{"name": "note", "type": "text"}]

        def reveal(self, _name):
            raise AssertionError("text must not be revealed when --output is invalid")

    monkeypatch.setattr(cli, "vault", TextVault())
    args = cli.build_parser().parse_args(
        ["unlock", "note", "--output", "should-not-exist.txt"]
    )

    assert args.handler(args) == 1
    assert "--output is only valid" in capsys.readouterr().err
