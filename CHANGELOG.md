# Changelog

## Unreleased

- Rework the desktop GUI against the unslop checklist. The gradient orb, the gradient header line, uppercase mono labels and all-pill controls are gone. Surfaces are graphite with one blued-steel accent for selection and focus, labels are sentence case, corners are sized to their element, and shortcuts appear as keycaps. States show as a dot and a label, colored only for Ready, Time reached or Waiting, and errors.
- A watch dial whose hands point at real times is now the product's mark: the logo, the empty vault (showing the current time), the review step, and a new release block in the item panel that sets the available-after date large beside its drand round. The empty vault now says what a lock does. "Check release / retry" is now "Check again".
- Changing the sort, filter or density no longer blocks vault actions for a moment. Saving those view preferences used to count as a running operation, so pressing Enter on a row right after a sort could be refused with "Wait for the current operation to finish", New lock switched off and the footer flashed "Working locally…".

## 2.0.0 — 2026-10-08 (alpha)

- Add an optional local desktop GUI with light/dark themes, a searchable vault list, inspector, command palette and native file selection/recovery.
- Keep cryptography and verified release decisions in Python behind a bounded, asynchronous application bridge.
- Add masked secret views, expiring reveal handles, explicit named deletion and revision checks for selected-record operations.
- Package desktop assets and add deterministic host/service and frontend tests. Native/browser acceptance remains subject to the validation record in `docs/GUI_VALIDATION.md`.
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
