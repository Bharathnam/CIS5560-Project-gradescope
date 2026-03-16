"""
miner.py — Miner implementation for the CIS 5560 blockchain project.

YOUR TASK: implement every function marked with `raise NotImplementedError`.

You may import anything from crypto_utils and chain_utils.
You may also use the Python standard library.
Do NOT add third-party dependencies.

UTXO set format:
    The UTXO set is a dict mapping outpoint tuples to output dicts:

        (txid: str, out_idx: int) -> {"value": int, "recipient": str}

    For example:
        {
            ("a3f9...", 0): {"value": 40, "recipient": "02ab..."},
            ("a3f9...", 1): {"value": 10, "recipient": "03cd..."},
        }

    You must choose a data structure that provides good worst-case lookup
    performance and is not vulnerable to algorithmic complexity / hash-flooding
    attacks. See the comment in utxo_initialize() for guidance.
"""

from crypto_utils import verify
from chain_utils import parse_transaction, compute_block_hash, compute_txid, compute_signing_bytes


# ---------------------------------------------------------------------------
# UTXO bookkeeping
# ---------------------------------------------------------------------------

def utxo_initialize(genesis_block: dict) -> dict:
    """
    Build and return the initial UTXO set from the genesis block.

    The genesis transaction has no inputs. All its outputs become the initial
    UTXOs. Use compute_txid() to get the genesis transaction's txid.

    DATA STRUCTURE NOTE:
        You must choose a UTXO set representation that resists hash-flooding
        DoS attacks (see Section 4 of the project spec). Add a brief comment
        here explaining your choice and why it is safe.

    Args:
        genesis_block: The first block in the chain (prev_hash is null).

    Returns:
        A UTXO set dict: {(txid, out_idx): {"value": int, "recipient": str}, ...}
    """
    raise NotImplementedError


def utxo_apply_transaction(utxo_set: dict, transaction: dict) -> dict:
    """
    Apply a (already-validated) transaction to the UTXO set in place.

    - Remove each input's referenced outpoint from utxo_set.
    - Add each new output as a fresh entry keyed by (txid, out_idx).

    Use compute_txid() to derive the txid for the new outputs.

    Args:
        utxo_set:    The current UTXO set (will be mutated).
        transaction: A validated transaction dict.

    Returns:
        The updated utxo_set (same object, mutated in place).
    """
    raise NotImplementedError


# ---------------------------------------------------------------------------
# Transaction validation
# ---------------------------------------------------------------------------

def transaction_validate(
    transaction: dict,
    utxo_set: dict,
    blocklist: set[str],
) -> None:
    """
    Validate a transaction against the current UTXO set and AML blocklist.

    Perform ALL of the following checks in order. Raise ValueError with a
    descriptive message if any check fails. Return None (implicitly) if all
    checks pass.

    Checks:
    1. No duplicate input outpoints within this transaction.
       (Two inputs cannot both reference the same (prev_txid, prev_out_idx).)

    2. Every input's outpoint (prev_txid, prev_out_idx) exists in utxo_set.

    3. Every input carries a valid ECDSA signature.
       - Use compute_signing_bytes(transaction) to get the bytes to verify.
       - The expected signer is the "recipient" of the UTXO being spent.
       - Use verify() from crypto_utils.

    4. Total input value == total output value (no money creation or destruction).
       Sum the "value" fields of the UTXOs consumed, and compare to the sum
       of the "value" fields of the transaction's outputs.

    5. AML: no output's "recipient" is in blocklist.

    Args:
        transaction: The transaction dict to validate.
        utxo_set:    The current UTXO set.
        blocklist:   Set of blocklisted public key hex strings.

    Raises:
        ValueError: With a descriptive message explaining which check failed.
    """
    raise NotImplementedError


# ---------------------------------------------------------------------------
# Appending blocks
# ---------------------------------------------------------------------------

def chain_append_block(
    chain: list[dict],
    utxo_set: dict,
    transaction: dict,
    blocklist: set[str] | None = None,
) -> tuple[list[dict], dict]:
    """
    Validate a transaction and, if valid, append it as a new block.

    Steps:
    1. Validate the transaction using transaction_validate().
       (If invalid, the ValueError propagates to the caller — do not catch it.)
    2. Compute prev_hash = compute_block_hash(chain[-1]).
    3. Construct the new block: {"prev_hash": prev_hash, "transaction": transaction}
    4. Append the new block to chain.
    5. Apply the transaction to utxo_set using utxo_apply_transaction().
    6. Return (chain, utxo_set).

    Args:
        chain:       The current chain (list of block dicts, genesis at index 0).
                     Must contain at least the genesis block.
        utxo_set:    The current UTXO set.
        transaction: The transaction to include in the new block.
        blocklist:   Set of blocklisted addresses for AML enforcement.
                     Defaults to empty set if not provided.

    Returns:
        (updated_chain, updated_utxo_set) — both are the same objects, mutated.

    Raises:
        ValueError: If the transaction is invalid for any reason.
    """
    raise NotImplementedError
