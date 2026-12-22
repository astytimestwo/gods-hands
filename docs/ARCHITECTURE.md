# Architecture and schema 7

CLI calls Vault for persistence, DrandClient for pinned Quicknet relay reads, and TLockEngine for local key wrapping. No payload or key is uploaded.

The optional desktop frontend calls `ApplicationService` through `DesktopBridge`, not through CLI output. pywebview loads packaged TypeScript-generated JavaScript and CSS from an in-memory HTML document, with no HTTP application server. An exact operation/field allowlist exposes only submit, poll and immediate secret cleanup; one worker performs network, crypto and file work. Native picker/drop results become expiring opaque file handles. The renderer cannot pass arbitrary source or destination paths to vault operations.

`Vault.inspect_items` authenticates metadata without returning keys/ciphertext; `check_release` verifies availability without revealing plaintext. Record revisions bind frontend selections to a specific encrypted record. Reveal, recovery and deletion can reject a changed record while preserving existing CLI defaults. No cryptographic format changes are introduced by the GUI.

Every new lock generates a random 32-byte key. Text uses Fernet; files use AES-256-CTR with HMAC-SHA256 and separate HKDF-derived keys. The key is wrapped to a future Quicknet round. Two verified relay views corroborate selection; the sealing margin is checked immediately before metadata replacement. After release the exact-round signature and FullIdent consistency proof are verified before returning a key.

## Bundle format

Exact fields: version, chain_hash, target_round, u, v, w. Version is godshands-tlock-v2. Chain parameters are pinned in the constants module. Rounds are positive uint64 integers.

The identity is SHA256(uint64-big-endian(round)), hashed to Quicknet's G1 domain. u is compressed G2 (96 bytes as hex); v and w are 32-byte hex strings. Signatures use compressed G1 (48 bytes). Decoding rejects infinity, invalid curve points and points outside the prime-order subgroup. Loading a vault checks only field names, sizes and encodings, because the curve check is slow and the metadata HMAC already covers the bytes; the curve check runs before a bundle is used to recover a key and when a vault is re-signed for a new device.

H2 = SHA256("IBE-H2" || GT), with GT serialized as twelve 48-byte big-endian field coefficients. H3 rejection-samples a scalar from sigma and message with the IBE-H3 tag. H4 = SHA256("IBE-H4" || sigma). This serialization is project-specific, not official age/tle interoperability.

## Persistence

JSON contains schema, items and _hmac. The HMAC covers sorted compact JSON with ASCII escaping over schema/items. Device-derived HMAC keys detect corruption but are reproducible by an administrator; they do not wrap drand data keys.

The stable device seed is HKDF-SHA3-512 over firmware identifiers (Windows CIM product and baseboard), the Linux machine-id or the macOS platform UUID, plus the machine architecture. The processor name is left out because on Linux it depends on which `uname` is installed; 2.0.0 mixed it in. The network adapter address is a last resort, and the hostname is never used. Writes always sign with this seed. Loading also accepts, without writing, the 2.0.0 seed and the exact v0.1.0 seed (firmware identifiers, adapter address and hostname, with and without OEM-placeholder filtering), each with the processor names this device may have reported; the next write re-signs with the stable seed. Firmware identifiers are probed once per Vault object. If no seed verifies, `VaultIntegrityError` fails closed. `rebind_device` (CLI `--allow-device-migration`) is the only path that re-signs such a vault: under the vault lock, and only a well-formed schema-7 document. Legacy soft-lock keys are derived from the seed that created them, so recovery tries each seed this device can produce, starting with the one that authenticated the vault. Fernet authentication rejects wrong seeds.

GVL2 file payloads contain four-byte magic, a 16-byte IV, a 32-byte HMAC and CTR ciphertext. HMAC covers magic, IV and ciphertext. HKDF-SHA256 separates encryption/MAC keys. Reveal authenticates once, then rereads/decrypts to a private temporary file while authenticating again, and publishes through an exclusive hard link. Where hard links are unsupported (FAT32/exFAT, cross-device), it instead copies into an exclusively created destination, which still never overwrites.

`lock_large(wipe_source=True)` refuses symbolic links and hard-linked or read-only sources before encrypting. It records the source's device, inode, size and modification time. After the lock commits, it overwrites the source once with random data and once with zeros, then deletes it, but only if that identity is unchanged. This is best effort and cannot reach copies kept by SSDs, copy-on-write or journaling filesystems, snapshots, backups or sync clients.

Writes hold a process lock, use unique sibling temporary files, flush/fsync and replace metadata atomically. A post-replacement durability failure preserves ciphertext, including recoverable orphan files. Orphans are not automatically deleted. Supported storage is local NTFS/ext4/APFS with hard-link support.

## Compatibility and audit

Only schema 7 is accepted. Existing soft entries remain revealable. Old permanent flags are ignored and removed on write; schema 5/6 is rejected without mutation.

The round-1000 signature is an independently published Quicknet vector. Golden ciphertext is a project regression fixture, not independent proof of correctness. Review must cover FullIdent domains/serialization, scalar sampling, entropy, side channels, relay freshness, resource bounds, filesystem races and crash recovery.
