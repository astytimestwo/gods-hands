# Changelog

## Unreleased

- Add an optional local desktop GUI with light/dark themes, a searchable vault list, inspector, command palette and native file selection/recovery.
- Keep cryptography and verified release decisions in Python behind a bounded, asynchronous application bridge.
- Add masked secret views, expiring reveal handles, explicit named deletion and revision checks for selected-record operations.
- Package desktop assets and add deterministic host/service and frontend tests. Native/browser acceptance remains subject to the validation record in `docs/GUI_VALIDATION.md`.

## 0.1.0 — audit candidate

- Package runtime under gods_hands with console, module and source launchers.
- Use drand for every new lock; preserve schema-7 soft recovery.
- Remove NIST/schema-5/6 support and the application permanence policy.
- Harden relay reads, lock waits, sealing deadlines and persistence failures.
- Define CLI exit codes and add cross-platform release verification.
- Use GPL-3.0-only consistently.

Independent professional auditing is pending.
