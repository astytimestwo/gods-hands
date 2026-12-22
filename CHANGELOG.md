# Changelog

## 2.1.0 — 2026-12-23 (alpha)

**Fixed: opening your vault**

- A Linux system update could make 2.0.0 refuse a vault as if it belonged to another computer. The device seed no longer depends on the processor name that `uname` prints. Vaults from 2.0.0 and v0.1.0 still open, and their next write re-signs them. After that, 2.0.0 may not recognise the device, so back up the vault folder first if you might go back.
- Vaults with many items were slow, and with several hundred a new lock could fail. Loading no longer repeats a slow curve check for every item; the check still runs before any key is recovered.
- An empty or relative `XDG_DATA_HOME` or `LOCALAPPDATA` is now ignored, as the specification asks. If you relied on one, your vault is in the folder it pointed to; open it with `--vault`.
- An interrupted file lock no longer leaves its encrypted copy behind, and a lock that was saved never loses its file.

**Fixed: desktop app**

- Closing the window during an operation froze the app for good. It now stays usable and says an operation is running.
- A lock or recovery that took longer than a minute could be reported as failed although it had worked.
- A Ready item turned back into "Waiting for verified release material" after a few seconds of viewing.
- A busy vault, a slow seal or a missing destination folder was shown as a damaged item.
- File locks set to an exact time opened late by however long encryption took.
- A file with a long name produced a lock name that was refused at the last step.
- A failed check could appear on a different item, and dates in other years had no year.
- Names containing characters that reverse or hide text now show them.
- Without a GTK or Qt web view on Linux, the app now says how to install one instead of "INTERNAL_ERROR". The new `gui-qt` extra installs Qt.

**Improved**

- Durations accept `15m`, `2h`, `3d` and `1w`. `list` shows when each item opens, and `lock` confirms it.
- `unlock --output` accepts a folder.
- Relay lookups finish at the first verified answer and have one overall time limit, so an unresponsive relay no longer holds up a reveal.
- New lock refuses a name that is already used before you seal, keeping what you typed. Enter moves to the review. Escape or a click outside asks again before discarding input. A new lock always appears, even with a filter on.
- The list, time presets and hidden secret are described better to screen readers.
- `run.sh` works through a symbolic link.

**Maintenance**

- Support Python 3.15. Update cryptography to 51.0.1, TypeScript to 7.1.2, Playwright to 1.66.1 and all GitHub Actions.
- CI now runs the desktop interface's build, type, unit and browser checks, audits the desktop dependencies and tests the installed desktop package.
- Release checksums can be verified next to the downloaded files, and release notes contain only that version.

**Desktop redesign**

- Rework the desktop GUI against the unslop checklist. The gradient orb, the gradient header line, uppercase mono labels and all-pill controls are gone. Surfaces are graphite with one blued-steel accent for selection and focus, labels are sentence case, corners are sized to their element, and shortcuts appear as keycaps. States show as a dot and a label, colored only for Ready, Time reached or Waiting, and errors.
- A watch dial whose hands point at real times is now the product's mark: the logo, the empty vault (showing the current time), the review step, and a new release block in the item panel that sets the available-after date large beside its drand round. The empty vault now says what a lock does. "Check release / retry" is now "Check again".
- Changing the sort, filter or density no longer blocks vault actions for a moment. Saving those view preferences used to count as a running operation, so pressing Enter on a row right after a sort could be refused with "Wait for the current operation to finish", New lock switched off and the footer flashed "Working locally…".

## 2.0.0 — 2026-10-08 (alpha)

- Add an optional local desktop GUI with light/dark themes, a searchable vault list, inspector, command palette and native file selection/recovery.
- Keep cryptography and verified release decisions in Python behind a bounded, asynchronous application bridge.
- Add masked secret views, expiring reveal handles, explicit named deletion and revision checks for selected-record operations.
- Package desktop assets and add deterministic host/service and frontend tests.
- Derive the device seed from firmware and operating-system identifiers instead of the hostname and network adapter. v0.1.0 vaults on Windows, Linux and macOS still open, and their next write re-signs them with the stable seed. Legacy soft locks stay recoverable on their original computer. Hardware identifiers are probed once per vault object.
- Add `--allow-device-migration`, which explicitly re-signs a moved vault under the vault lock. Malformed, unsigned and unsupported vaults are never re-signed.
- Ask for confirmation before `delete` at a terminal; `--yes`/`--force` skip it.
- Add `lock-file --shred` for a best-effort overwrite and delete of the source after the lock commits. It refuses symbolic links and hard-linked or read-only sources, and never wipes a source that changed during locking.
- Recover files to filesystems without hard links (FAT32, exFAT, other devices) through an exclusive copy that still never overwrites.
- Redesign the desktop GUI in a dark, xAI-inspired language: a near-black canvas, outline pills, weight-400 type with mono eyebrows, and hairlines in place of shadows. A small accent palette carries meaning: state chips, the selection marker, focus rings and the dusk/horizon gradients. Dark is the default, and Light and System remain available. Filters are a one-click chip group. Below 1040 px the inspector docks beside the list.
- Dialogs now close on Escape and keep Tab inside the dialog even after a busy control dropped focus. Busy buttons hand focus back when re-enabled. New-lock validation errors appear at the top of the dialog. The exact-time preset shows as pressed. The reveal view no longer changes height when shown.

## 0.1.0 — audit candidate

- Package runtime under gods_hands with console, module and source launchers.
- Use drand for every new lock; preserve schema-7 soft recovery.
- Remove NIST/schema-5/6 support and the application permanence policy.
- Harden relay reads, lock waits, sealing deadlines and persistence failures.
- Define CLI exit codes and add cross-platform release verification.
- Use GPL-3.0-only consistently.

Independent professional auditing is pending.
