# God's Hands: lock text and files until a future date

God's Hands encrypts your data so it can only be opened after a time you choose. Nobody can open it early, not even you. Use it as a digital time capsule, or to keep something away from yourself for a while. It has a desktop app and a command line, for Windows, macOS and Linux.

The key doesn't exist yet when you lock. It comes from [drand Quicknet](https://drand.love), a public service that publishes a new signature every three seconds; your lock opens with the signature for its moment. Nothing is uploaded. Everything stays on your computer.

[![Release checks](https://github.com/astytimestwo/gods-hands/actions/workflows/tests.yml/badge.svg)](https://github.com/astytimestwo/gods-hands/actions/workflows/tests.yml)
![Version 2.1.0 alpha](https://img.shields.io/badge/version-2.1.0--alpha-orange)
![Python 3.10–3.15](https://img.shields.io/badge/python-3.10--3.15-blue)
![License GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-green)

> [!WARNING]
> **Alpha software.** The timelock cryptography is a custom Python implementation that has **not** had an independent audit. Keep separate backups of anything you can't afford to lose.

![The God's Hands desktop app showing a vault of locked secrets and files](docs/images/vault.png)

## Contents

- [How it works](#how-it-works)
- [Install](#install)
- [Desktop app](#desktop-app)
- [Command line](#command-line)
- [What it protects, and what it doesn't](#what-it-protects-and-what-it-doesnt)
- [Moving, upgrading and backups](#moving-upgrading-and-backups)
- [Questions](#questions)
- [Development](#development)

## How it works

1. **You lock something.** Pick a secret or a file and a release time. God's Hands encrypts it to the drand round that will be published just after that time.
2. **You wait.** Until drand publishes that round's signature, nobody can decrypt it — not you, not God's Hands.
3. **You reveal it.** Once the signature exists, God's Hands fetches it, verifies it and decrypts your data. The signature is cached, so later reveals work offline.

> [!NOTE]
> **"Time reached" is not "Ready".** A countdown hitting zero only means the release time has passed. An item is Ready once the verified signature has actually been fetched.

## Install

Requires **Python 3.10–3.15** on Windows, macOS or Linux.

```sh
git clone https://github.com/astytimestwo/gods-hands.git
cd gods-hands
python -m venv .venv    # on Linux and macOS: python3 -m venv .venv
```

Activate the environment (`.venv\Scripts\activate` on Windows, `source .venv/bin/activate` elsewhere), then:

```sh
python -m pip install -e ".[gui]"   # app + desktop GUI
# or: python -m pip install -e .    # command line only
```

On **Linux**, the desktop app also needs a web view that Python can see. The simplest way is to install `".[gui-qt]"` instead of `".[gui]"` (about 600 MB). To use your system's smaller GTK one, follow the [desktop guide](docs/GUI.md#install-and-launch).

Keep the vault on a normal local disk (NTFS, APFS, ext4). Network shares and cloud-sync folders such as OneDrive or Dropbox are not supported.

## Desktop app

```sh
gods-hands-gui
```

| Platform | Needs |
| --- | --- |
| Windows | WebView2 (built into Windows 11) |
| macOS | Nothing extra (uses WebKit) |
| Linux | Qt (`".[gui-qt]"`) or the system's GTK/WebKit |

The app runs entirely from local files: no server, no analytics, no remote resources, and no Node.js. See the [desktop guide](docs/GUI.md) for setup details and current validation status.

**Using it**

- **New lock:** write a secret or drop in a file, choose a duration or exact time, review, confirm.
- **Vault list:** search, filter (Locked, Ready, Secrets, Files), sort by any column, and open details in the side panel.
- **Revealing:** secrets start hidden. Showing or copying is a deliberate click, and a shown secret hides again after 15, 30 or 60 seconds or when the window loses focus.

> [!CAUTION]
> Copied secrets are **not** cleared from the clipboard automatically. Clipboard history and sync can keep copies.

**Keyboard shortcuts**

| Keys | Action |
| --- | --- |
| <kbd>Ctrl/Cmd</kbd> + <kbd>N</kbd> | New lock |
| <kbd>Ctrl/Cmd</kbd> + <kbd>K</kbd> | Command palette |
| <kbd>/</kbd> | Search |
| <kbd>↑</kbd> <kbd>↓</kbd> then <kbd>Enter</kbd> | Move through items, open or reveal |
| <kbd>Shift</kbd> + <kbd>F10</kbd> | Item menu |
| <kbd>Ctrl/Cmd</kbd> + <kbd>,</kbd> | Settings |
| <kbd>Esc</kbd> | Close |

To use a different vault file: `gods-hands-gui --vault "/path/to/vault.json"`.

## Command line

| Task | Command |
| --- | --- |
| List everything | `gods-hands list` |
| Lock a secret for 10 minutes | `gods-hands lock private-note 10` |
| Lock a secret from another program | `some-command \| gods-hands lock private-note 10 --stdin` |
| Lock a file for 3 days | `gods-hands lock-file document report.pdf 3d` |
| Lock a file and wipe the original | `gods-hands lock-file document report.pdf 10 --shred` |
| Reveal a secret | `gods-hands unlock private-note` |
| Recover a file | `gods-hands unlock document --output recovered.pdf` |
| Recover a file into a folder | `gods-hands unlock document --output ~/Documents` |
| Delete an entry | `gods-hands delete private-note` |

**Details worth knowing**

- **Durations** are minutes, or a number with `m`, `h`, `d` or `w`: `90`, `15m`, `2h`, `3d`, `1w`. Decimals work, up to 1,825 days. The lock rounds up to the next drand round and adds a 30-second safety margin.
- **Creating a lock** needs the internet: two independent drand relays must agree on the current round.
- **Secrets** are typed at a hidden prompt or piped in with `--stdin`, never passed as arguments.
- **Revealed text** is printed to the terminal. Terminal logs, recordings and redirected output can keep it.
- **Recovered files** never overwrite anything. Without `--output`, files go to your Downloads folder.
- **`delete` and `--shred`** ask for confirmation at a terminal. Add `--yes` to skip the question. Scripts and pipes are never prompted.
- **Another vault:** put `--vault PATH` before the command, e.g. `gods-hands --vault ./test.json list`.

<details>
<summary><strong>How <code>--shred</code> works</strong></summary>

The original file is overwritten and deleted only **after** the lock is safely saved. God's Hands refuses to shred symbolic links, hard-linked files and read-only files, and leaves the original alone if it changed while being locked.

Shredding is best effort. SSDs, copy-on-write filesystems, snapshots, backups and sync clients may still hold earlier copies.
</details>

<details>
<summary><strong>Exit codes and other launchers</strong></summary>

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Input, data or file error |
| 2 | Invalid arguments |
| 3 | Still locked |
| 4 | Network unavailable |

`python -m gods_hands`, `python cli.py`, `run.bat` and `bash run.sh` work too, including from outside the project folder.
</details>

## What it protects, and what it doesn't

**It protects against** opening a lock early. Without drand's signature for the target round, the data can't be decrypted, and there is no backdoor.

**It does not protect against:**

- **Someone with control of your computer.** An administrator can capture what you type while sealing, keep the original, change the code, or simply delete the encrypted file. Local ciphertext can always be deleted.
- **Anyone after the release time.** Once the signature is public, anyone with a copy of the encrypted data can decrypt it.
- **Copies on other computers.** Each vault is signed with a key derived from your computer's identity. That catches corruption and use on the wrong device through this app, but it is a tamper check, not encryption to your hardware, and an administrator can reproduce the device key.

It also relies on drand being honest and continuing to run, on secure randomness while sealing, and on fresh, agreeing relays. Python can't guarantee constant-time cryptography or wiping secrets from memory, and the scheme isn't post-quantum. The file format is specific to this project, not the official tlock/age format.

See the [security policy](SECURITY.md) to report a problem.

## Moving, upgrading and backups

**Where the vault lives**

| System | Location |
| --- | --- |
| Windows | `%LOCALAPPDATA%\GodsHands` |
| macOS / Linux | `$XDG_DATA_HOME/GodsHands` or `~/.local/share/GodsHands` |

**Backups:** copy the whole vault folder while God's Hands isn't running an operation.

**Moving to a new computer:** the vault is signed for the computer it lives on. After moving it, or after a hardware change, run one command with `--allow-device-migration` to re-sign it, for example `gods-hands --allow-device-migration list`. That one run skips the device check, so only do it for a vault you trust. Old-style "soft" locks can only be revealed on the computer that created them.

<details>
<summary><strong>Upgrading from older versions</strong></summary>

- **From 2.0.0:** vaults open unchanged. After 2.1.0 changes a vault, 2.0.0 may no longer recognise the device, so back up the folder first if you might go back.
- **From v0.1.0:** vaults open unchanged. The next change re-signs them with the new device key, after which v0.1.0 will no longer recognise the device. Back up the vault folder first if you might go back.
- **Schema:** only schema 7 is supported. Recover schema 5/6 or NIST-based entries with an earlier trusted version before upgrading. Unsupported vaults are never converted or deleted automatically.
- **Historical tlock-v1 bundles** used the wrong hash domain and can't be recovered with genuine Quicknet signatures.
- **`--permanent`** has been removed. Existing permanent flags are ignored and dropped on the next write.
</details>

## Questions

**What if drand shuts down?** Then locks that haven't opened yet can't be opened. That is the main reason to keep a separate copy of anything you can't lose.

**Can I open a lock early if I change my mind?** No. There is no backdoor and no reset.

**Can changing my computer's clock open it?** No. It needs the published signature, not the time on your computer. (Old "soft" locks from early versions are the exception: they use a local timer.)

**Is it compatible with tlock or age files?** No. It uses the same drand network but its own file format.

## Development

- [Roadmap](ROADMAP.md) — what's planned next
- [Contributing](CONTRIBUTING.md) — setup, tests and checks
- [Architecture](docs/ARCHITECTURE.md) — how the pieces fit together
- [Release checklist](docs/RELEASE.md)
- [Changelog](CHANGELOG.md)

The code lives in `gods_hands/`, the tests in `tests/`, and the desktop interface source in `ui/`.

## License

[GPL-3.0-only](LICENSE)
