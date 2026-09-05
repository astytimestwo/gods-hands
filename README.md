# God's Hands

A local command-line vault for text and files encrypted to future drand Quicknet rounds. Every new lock, including short delays, requires the target round's verified BLS signature to recover its data key. Plaintext and ciphertext stay on your computer.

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

```sh
gods-hands list
gods-hands lock private-note 10
secret-producing-command | gods-hands lock private-note 10 --stdin
gods-hands lock-file document "/path/to/document.pdf" 10
gods-hands unlock private-note
gods-hands unlock document --output "/path/to/recovered.pdf"
gods-hands delete private-note
```

Durations are positive minutes, at most 1,825 days. Selection rounds upward and includes a 30-second sealing margin. Creation requires two corroborating HTTPS relays; initial reveal requires an available verified signature. Successful reveal caches the public signature for offline use. A countdown reaching zero does not prove release material is available.

Secrets use a hidden prompt or stdin, never positional arguments. Source files remain untouched. Reveal destinations are never overwritten. Local ciphertext can be deleted at any time; there is no anti-deletion guarantee.

Text `unlock` deliberately writes recovered plaintext to stdout. Run it only in a trusted terminal or pipeline; terminal recording, shell transcripts, redirection and captured job logs can retain that plaintext.

Alternative entry points are `python -m gods_hands`, `python cli.py`, `run.bat`, and `bash run.sh`. The launchers work outside the checkout. Exit codes: 0 success, 1 input/data/IO error, 2 argument usage, 3 locked, 4 network unavailable.

Storage defaults to `%LOCALAPPDATA%/GodsHands` on Windows and `$XDG_DATA_HOME/GodsHands` or `~/.local/share/GodsHands` elsewhere. Override with `--vault PATH` before the command. Back up the complete vault directory while no operation is running.

## Security and recovery

Timelock security assumes honest sealing, secure randomness, the pinned Quicknet threshold and cryptography, and sufficiently fresh corroborating relays. Administrators can capture plaintext during sealing, retain originals, modify code, or delete ciphertext. There is no early-release backdoor.

Device-derived metadata HMACs detect corruption and wrong-device use through this application. They do not cryptographically bind drand data keys to hardware. Administrators can reproduce these keys; device changes may prevent normal recovery. After release, anyone holding ciphertext and its public signature can decrypt by bypassing the metadata gate.

The bundle is project-specific, not official tle/age wire format. Python cannot guarantee constant-time pairing arithmetic or secure secret-memory erasure. Network continuity and post-quantum security are not guaranteed.

## Upgrading

Only schema 7 is supported, including reveal of existing soft locks. New entries always use drand. Schema 5/6 and NIST runtime support are removed; recover old entries with a trusted earlier version before upgrading. Historical tlock-v1 bundles used the wrong hash domain and cannot be recovered with genuine Quicknet signatures. Unsupported vaults are never automatically converted or deleted.

The old `--permanent` option and Python parameter are removed. Existing flags are ignored and stripped on the next write.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md), [security policy](SECURITY.md), [architecture](docs/ARCHITECTURE.md), and [release checklist](docs/RELEASE.md). The historical audit describes an earlier revision, not validation of this release.

Runtime code lives in `gods_hands/`; deterministic regressions live in `tests/`. Local assets in `unrelated_files/`, environments, vaults and build output are excluded from publication.

## License

GPL-3.0-only. See [LICENSE](LICENSE).
