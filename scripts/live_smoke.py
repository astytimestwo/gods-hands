"""Opt-in Quicknet seal/reveal using only disposable synthetic data."""

import tempfile
import time
from pathlib import Path

from gods_hands.vault_logic import Vault, VaultLockedError, VaultOfflineError


def main():
    with tempfile.TemporaryDirectory(prefix="gods-hands-live-") as directory:
        vault = Vault(str(Path(directory) / "vault.json"))
        result = vault.lock("smoke", "synthetic public smoke-test payload", 1 / 86400)
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            try:
                value = vault.reveal("smoke")
                if value["secret"] != "synthetic public smoke-test payload":
                    raise RuntimeError("Live round-trip mismatch")
                print(
                    f"Verified Quicknet seal/reveal at round {result['target_round']}."
                )
                return
            except (VaultLockedError, VaultOfflineError):
                time.sleep(3)
        raise RuntimeError("Live smoke test timed out awaiting verified release")


if __name__ == "__main__":
    main()
