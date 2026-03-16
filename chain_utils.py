"""
chain_utils.py — Chain and block utilities for the CIS 5560 blockchain project.

DO NOT MODIFY THIS FILE.

Provides:
  - Chain file loading
  - Block and transaction parsing
  - Canonical hashing for blocks and transactions
  - Signing-byte computation for ECDSA verification
  - Blocklist loading
"""

import copy
import hashlib
import json


# ---------------------------------------------------------------------------
# Canonical serialization
# ---------------------------------------------------------------------------

def _canonical_json(obj) -> str:
    """
    Produce a canonical, deterministic JSON string.
    Keys are sorted; no extra whitespace.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


# ---------------------------------------------------------------------------
# Chain / block parsing
# ---------------------------------------------------------------------------

def parse_chain(path: str) -> list[dict]:
    """
    Load a chain from a JSON file.

    The file must contain a JSON array of block objects ordered from genesis
    (index 0) to the current tip.

    Args:
        path: File system path to the chain JSON file.

    Returns:
        Ordered list of block dicts, genesis first.
    """
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def parse_transaction(block: dict) -> dict:
    """
    Extract and return the transaction dict from a block dict.

    Args:
        block: A block dict with at least a "transaction" key.

    Returns:
        The transaction dict.
    """
    return block["transaction"]


# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------

def compute_block_hash(block: dict) -> str:
    """
    Compute the canonical SHA-256 hex hash of a block.

    This hash covers both the "prev_hash" and "transaction" fields (including
    all input signatures). It is the value stored in the next block's
    "prev_hash" field.

    Args:
        block: A block dict.

    Returns:
        Lowercase hex SHA-256 digest (64 characters).
    """
    serialized = _canonical_json(block).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def compute_txid(transaction: dict) -> str:
    """
    Compute the canonical txid of a transaction.

    The txid is the SHA-256 hash of the canonical JSON of the full transaction,
    including all input signatures.

    Args:
        transaction: A transaction dict.

    Returns:
        Lowercase hex SHA-256 digest (64 characters).
    """
    serialized = _canonical_json(transaction).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def compute_signing_bytes(transaction: dict) -> bytes:
    """
    Return the bytes that should be passed to sign() / verify() for each input.

    To avoid a circular dependency (the signature cannot cover itself), this
    function returns the canonical JSON encoding of the transaction with all
    input "signature" fields replaced by null.

    All inputs in the same transaction are signed over the same bytes, so
    a single call to sign() covers the entire transaction structure.

    Args:
        transaction: A transaction dict (may or may not already have signatures).

    Returns:
        UTF-8 encoded canonical JSON bytes of the signature-nulled transaction.
    """
    tx_copy = copy.deepcopy(transaction)
    for inp in tx_copy.get("inputs", []):
        inp["signature"] = None
    return _canonical_json(tx_copy).encode("utf-8")


# ---------------------------------------------------------------------------
# Blocklist
# ---------------------------------------------------------------------------

def load_blocklist(path: str) -> set[str]:
    """
    Load a blocklist JSON file.

    The file must contain a JSON array of compressed secp256k1 public key
    hex strings.

    Args:
        path: File system path to the blocklist JSON file.

    Returns:
        A set of public key hex strings.
    """
    with open(path, "r", encoding="utf-8") as fh:
        return set(json.load(fh))


# ---------------------------------------------------------------------------
# Chain file persistence
# ---------------------------------------------------------------------------

def save_chain(chain: list[dict], path: str) -> None:
    """
    Write a chain to a JSON file.

    Args:
        chain: Ordered list of block dicts, genesis first.
        path:  Destination file path.
    """
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(chain, fh, indent=2)
