# Security policy

Version 0.1.0 is an unaudited alpha. The maintained line is the latest 0.1.x release.

Use [private vulnerability reporting](https://github.com/astytimestwo/gods-hands/security/advisories/new). Include the affected commit/version, a synthetic reproduction, impact and suggested remediation. Never attach real secrets, personal files or vault backups, or post exploit details in public issues.

## Threat model

After honest sealing, early recovery of a new entry should require compromising the pinned Quicknet threshold or underlying cryptography. Signatures are checked locally. Freshness depends on corroborating HTTPS relays: valid historical signatures alone do not establish current time.

Administrators can capture plaintext during sealing, retain original files, modify the program, delete data or reproduce metadata keys. Device binding is a compatibility/corruption check, not a hardware boundary. No anti-deletion or post-quantum guarantee exists.

Outages can delay reveal indefinitely. Python cannot promise secret-memory erasure or constant-time pairing operations. The tlock bundle is distinct from official tle/age. Independent cryptographic and filesystem review remains required; see docs/ARCHITECTURE.md and docs/RELEASE.md.
