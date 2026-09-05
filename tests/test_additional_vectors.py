"""Additional production Quicknet vector and malformed metadata regressions."""

import hashlib
import warnings

import pytest

from gods_hands import cli
from gods_hands.tlock_engine import TLockEngine
from gods_hands.vault_logic import Vault, VaultError


def test_independent_round_2000_vector():
    # Retrieved 2026-09-05 from the pinned production chain endpoint:
    # https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/2000
    signature = bytes.fromhex(
        "b6cb8f482a0b15d45936a4c4ea08e98a087e71787caee3f4d07a8a9843b1bc5423c6b3c22f446488b3137eaca799c77e"
    )
    assert (
        hashlib.sha256(signature).hexdigest()
        == "e966293dee0664555add6ae4beacf630b65c61eba85af2b63021ab8da20975a9"
    )
    TLockEngine.verify_round_signature(2000, signature)
    key = bytes(reversed(range(32)))
    assert TLockEngine.decrypt_dek(TLockEngine.encrypt_dek(key, 2000), signature) == key


def test_hidden_prompt_refuses_echo_fallback(monkeypatch):
    def insecure_prompt(*args):
        warnings.warn("Echo would be enabled", cli.getpass.GetPassWarning, stacklevel=1)
        pytest.fail("Must abort before fallback reads a secret")

    monkeypatch.setattr(cli.getpass, "getpass", insecure_prompt)
    with pytest.raises(ValueError, match="Hidden input"):
        cli._read_secret(False)


@pytest.mark.parametrize("value", [[], {}, None, 1])
def test_schema_types_cannot_escape_validation(value):
    vault = Vault.__new__(Vault)
    with pytest.raises(VaultError):
        vault._validate_document({"schema": value, "items": {}})
