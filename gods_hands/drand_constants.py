"""Pinned parameters for the drand quicknet production chain."""

CHAIN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
PUBLIC_KEY_HEX = (
    "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c"
    "8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb"
    "5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a"
)
GENESIS_TIME = 1_692_803_367
PERIOD = 3
SCHEME_ID = "bls-unchained-g1-rfc9380"

# This suffix is part of quicknet's RFC 9380 ciphersuite identifier. Omitting
# ``NUL_`` creates a different hash-to-curve domain and makes real quicknet
# signatures unusable for timelock decryption.
BLS_DST_G1 = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"

MAX_ROUND = (1 << 64) - 1
