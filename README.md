# God's Hands

A local vault for text and files encrypted to future drand Quicknet rounds, with a command-line interface and an optional desktop GUI. Every new lock, including short delays, requires the target round's verified BLS signature to recover its data key. Plaintext and ciphertext stay on your computer.

Version 0.1.0 is an alpha audit candidate. The custom Python timelock implementation has not received an independent cryptographic audit. Keep separate backups of irreplaceable data.

## Installation

Python 3.10–3.14 on Windows, Linux and macOS. Use a local filesystem with atomic replacement and hard links, such as NTFS, ext4 or APFS. Active vaults on network shares or cloud-sync folders are unsupported.

```sh
python -m venv .venv
# Activate the virtual environment, then:
python -m pip install -e .
gods-hands --version
```

## Usage

### Desktop

From this checkout, in your activated virtual environment:

```sh
python -m pip install -e ".[gui]"
gods-hands-gui
# Equivalent module launcher:
python -m gods_hands.gui
# Optional: choose a different local vault (not a cloud-sync folder):
gods-hands-gui --vault "/path/to/local/vault.json"
```

The desktop interface is an unreleased addition to this source tree, not part of the published v0.1.0 CLI release. It uses pywebview and locally bundled assets; Node.js is not required to launch it. Windows needs WebView2, macOS uses its native WebKit, and Linux needs a supported GTK/WebKit or Qt backend. See the [desktop setup and verification guide](docs/GUI.md) for platform prerequisites and current validation limits.

The Vault list supports search, filters, sortable columns, compact density and a right-hand inspector. Create a secret or select/drop a file, choose a duration or exact time, then review and confirm. Quicknet's final available-after time is reported after sealing. **Time reached is not Ready:** check availability to obtain verified release material.

Secrets start masked. Show and Copy are deliberate; revealed views expire after 15, 30 or 60 seconds and close on focus loss. Copying does not automatically clear the system clipboard; clipboard history, sync and other applications may retain copies. Neither Python nor the webview can guarantee secret-memory erasure.

Shortcuts: Ctrl/Cmd+N creates a lock, Ctrl/Cmd+K opens commands, `/` searches, arrows navigate rows, Enter opens/reveals, Esc closes, and Ctrl/Cmd+, opens settings. A row's context menu is also available with Shift+F10. No analytics, remote UI resources or application server are used.

### Command line

```sh
gods-hands list
gods-hands lock private-note 10
secret-producing-command | gods-hands lock private-note 10 --stdin
gods-hands lock-file document "/path/to/document.pdf" 10
gods-hands unlock private-note
gods-hands unlock document --output "/path/to/recovered.pdf"
gods-hands delete private-note
gods-hands lock-file document "/path/to/document.pdf" 10 --shred
gods-hands --allow-device-migration list
```

Durations are positive minutes, at most 1,825 days. Selection rounds upward and includes a 30-second sealing margin. Creation requires two corroborating HTTPS relays; initial reveal requires an available verified signature. Successful reveal caches the public signature for offline use. A countdown reaching zero does not prove release material is available.

Secrets use a hidden prompt or stdin, never positional arguments. Source files remain untouched unless you pass `--shred`, which overwrites and deletes the source only after the lock commits. It refuses symbolic links and hard-linked or read-only files before locking, and keeps a source that changed while it was being locked. Overwriting is best effort: SSDs, copy-on-write filesystems, snapshots, backups and sync clients may keep earlier copies. Reveal destinations are never overwritten. Local ciphertext can be deleted at any time; there is no anti-deletion guarantee.

At a terminal, `delete` and `lock-file --shred` ask for confirmation; `--yes` (or `delete --force`) skips the prompt. Non-interactive runs, such as scripts and pipes, do not prompt.

Text `unlock` deliberately writes recovered plaintext to stdout. Run it only in a trusted terminal or pipeline; terminal recording, shell transcripts, redirection and captured job logs can retain that plaintext.

Alternative entry points are `python -m gods_hands`, `python cli.py`, `run.bat`, and `bash run.sh`. The launchers work outside the checkout. Exit codes: 0 success, 1 input/data/IO error, 2 argument usage, 3 locked, 4 network unavailable.

Storage defaults to `%LOCALAPPDATA%/GodsHands` on Windows and `$XDG_DATA_HOME/GodsHands` or `~/.local/share/GodsHands` elsewhere. Override with `--vault PATH` before the command. Back up the complete vault directory while no operation is running.

## Security and recovery

Timelock security assumes honest sealing, secure randomness, the pinned Quicknet threshold and cryptography, and sufficiently fresh corroborating relays. Administrators can capture plaintext during sealing, retain originals, modify code, or delete ciphertext. There is no early-release backdoor.

Device-derived metadata HMACs detect corruption and wrong-device use through this application. They do not cryptographically bind drand data keys to hardware. Administrators can reproduce these keys. After release, anyone holding ciphertext and its public signature can decrypt by bypassing the metadata gate.

The device seed comes from firmware and operating-system identifiers, not the hostname or network adapters; the adapter address is used only when a computer exposes nothing else. After moving a vault to another computer, or a hardware identity change, run one command with `--allow-device-migration` to re-sign it there. That single rewrite skips the metadata check, so use it only for a vault you trust; entries keep their own authentication. Legacy soft locks can only be revealed on the computer that created them.

The bundle is project-specific, not official tle/age wire format. Python cannot guarantee constant-time pairing arithmetic or secure secret-memory erasure. Network continuity and post-quantum security are not guaranteed.

## Upgrading

Only schema 7 is supported, including reveal of existing soft locks. New entries always use drand. Schema 5/6 and NIST runtime support are removed; recover old entries with a trusted earlier version before upgrading. Historical tlock-v1 bundles used the wrong hash domain and cannot be recovered with genuine Quicknet signatures. Unsupported vaults are never automatically converted or deleted.

The old `--permanent` option and Python parameter are removed. Existing flags are ignored and stripped on the next write.

Vaults written by v0.1.0, which bound metadata to the hostname and a network adapter, open unchanged. Their next write re-signs them with the stable device seed, after which v0.1.0 reports a different device. Back up the vault directory before upgrading if you might go back.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md), [security policy](SECURITY.md), [architecture](docs/ARCHITECTURE.md), and [release checklist](docs/RELEASE.md). The historical audit describes an earlier revision, not validation of this release.

Runtime code lives in `gods_hands/`; deterministic regressions live in `tests/`. Local assets in `unrelated_files/`, environments, vaults and build output are excluded from publication.

## License

GPL-3.0-only. See [LICENSE](LICENSE).
