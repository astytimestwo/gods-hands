# God's Hands — Engineering Roadmap & Task Division

> **Mission Statement:** A locked secret cannot be decrypted before its drand round is published, and decrypts cleanly and reliably once that round's verified signature is available. A countdown reaching zero is not release; the verified signature is.  
> **Development Approach:** Slow, methodical, high-precision engineering with zero regressions, strict type-checking, and comprehensive unit/hardening test coverage.

---

## Phase 1: Core Lock & Recovery Reliability [COMPLETED]

### Task 1.1: Machine-ID De-Risking & Lockout Prevention [COMPLETED]
- **Status:** Done and reviewed on 2026-10-08. The stable seed uses firmware and OS identifiers; the hostname is never used, and the MAC address only when nothing else exists. v0.1.0 vaults open unchanged and are re-signed with the stable seed on their next write. `--allow-device-migration` explicitly re-signs a moved vault through `Vault.rebind_device()` under the vault lock. Legacy soft-lock keys stay recoverable. Tests are pinned to golden seeds from the shipped v0.1.0 code. The review fixed a Linux/macOS lockout regression, perpetual legacy signing (and its PowerShell probe cost), and an unlocked, error-swallowing migration path.

### Task 1.2: CLI Deletion Safeguard [COMPLETED]
- **Status:** Done. `cmd_delete` prompts `[y/N]` at a terminal; `-y`, `--yes`, `-f` and `--force` skip it. Non-interactive runs never prompt, which keeps v0.1.0 scripts working. Verified by unit tests, including interrupted prompts.

### Task 1.3: Universal Filesystem Recovery (USB / exFAT / FAT32) [COMPLETED]
- **Status:** Done. `_stream_decrypt_file` detects unsupported hard links (`errno.EXDEV`, `errno.EPERM`, `errno.ENOTSUP`, `winerror=1`, `winerror=17`) and falls back to atomic exclusive file creation (`open(..., "xb")`) with streaming copy, strictly preserving no-clobber invariants. Verified by unit tests.

### Task 1.4: Source File Shredding (`--shred / --wipe-source`) [COMPLETED]
- **Status:** Done and reviewed on 2026-10-08. `--shred` / `--wipe-source` (with `-y` / `--yes`) overwrites the source with random data, then zeros, and deletes it, strictly after the vault commit. It refuses symbolic links and hard-linked or read-only sources before locking, and never wipes a source that changed during locking. The overwrite is best effort and documented as such: SSDs, copy-on-write filesystems, snapshots, backups and sync clients may keep copies.

### Still open before Phase 1 sign-off
- Finish the browser suite in daytime (`cd ui && GH_BROWSER_CHANNEL=msedge npm run test:browser`). The first complete run passed 3 of 11; 7 were cut short when Edge was terminated late at night, and 1 test race is fixed but not yet rerun. Then complete native GUI acceptance per `docs/GUI_VALIDATION.md`.
- Run the full matrix in CI on Linux and macOS, which this review could only simulate on Windows.

---

## Phase 2: Network Resilience & Operational Freedom

### Task 2.1: Offline Lock Creation (`--offline`)
- **Objective:** Allow locking secrets on air-gapped computers, during flights, or during internet outages.
- **Changes:**
  - Allow users to specify `--offline` with `--target-round <ROUND>` or an explicit future timestamp.
  - Calculate target rounds offline using pinned genesis time (`1692803367`) and period (`3s`).
  - Display explicit warnings regarding local clock accuracy.

### Task 2.2: Configurable Relays & Proxy Support
- **Objective:** Eliminate single-point-of-failure relay outages and bypass corporate/regional firewalls.
- **Changes:**
  - Support `--relay <URL>` in CLI and custom relays in GUI settings.
  - Respect standard environment variables: `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`.
  - Support Tor `.onion` drand relay endpoints.

### Task 2.3: GUI Background Worker Separation
- **Objective:** Prevent the desktop UI from freezing during heavy disk or network operations.
- **Changes:**
  - In `gods_hands/gui_bridge.py`, separate long-running streaming file I/O into a distinct worker thread, keeping metadata queries and UI navigation responsive.

---

## Phase 3: Ecosystem Interoperability & Performance

### Task 3.1: Standard `age`/`tlock` Interoperability
- **Objective:** Prevent vendor lock-in by supporting the standard drand timelock wire format.
- **Changes:**
  - Implement an export command (`gods-hands export --format age`) to produce files decryptable by standard `tlock` and `age-plugin-tlock` utilities.

### Task 3.2: Single-Pass Streaming File Decryption
- **Objective:** Halve disk I/O when recovering large files.
- **Changes:**
  - Transition from two-pass whole-file HMAC to chunked authenticated encryption (chunked AEAD), verifying tags per 8 MB block.

### Task 3.3: Persistent GUI `READY` States
- **Objective:** Prevent loss of verified availability status when closing the desktop app.
- **Changes:**
  - Cache verified round signatures in `vault.json` upon availability checks, preserving `READY` states across application restarts.
