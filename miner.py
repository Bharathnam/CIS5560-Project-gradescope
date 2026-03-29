"""
miner.py — Miner implementation for the CIS 5560 blockchain project.

YOUR TASK: implement every method marked with `raise NotImplementedError`.

You may import anything from crypto_utils and chain_utils.
You may also use the Python standard library.
Do NOT add third-party dependencies.
"""

from crypto_utils import verify
from chain_utils import parse_transaction, compute_block_hash, compute_txid, compute_signing_bytes


class Miner:
    """
    A stateful miner that maintains a blockchain and its UTXO set.

    After construction, self.chain must be a list of block dicts with the
    genesis block at index 0.
    """

    def __init__(self, genesis_block: dict) -> None:
        """
        Initialize the miner from a genesis block.

        The miner must be ready to validate and append further transactions
        on top of the genesis block.

        Include a brief comment in your implementation explaining your choice
        of data structure for tracking unspent outputs and why it is
        appropriate here.

        Args:
            genesis_block: The first block in the chain (prev_hash is None).
        """
        raise NotImplementedError

    def apply_transaction(self, transaction: dict) -> None:
        """
        Apply an already-validated transaction, updating internal UTXO state.

        Consumed outpoints must no longer be spendable after this call.
        Newly created outpoints must become spendable.

        Args:
            transaction: A validated transaction dict.
        """
        raise NotImplementedError

    def validate_transaction(
        self,
        transaction: dict,
        blocklist: set[str],
    ) -> None:
        """
        Validate a transaction against current UTXO state and an AML blocklist.

        Raise ValueError with a descriptive message if any of the following
        checks fail; return None (implicitly) if all pass:

        1. No duplicate input outpoints within this transaction.
        2. Every input's outpoint exists as an unspent output.
        3. Every input carries a valid ECDSA signature from the UTXO's owner.
           Use compute_signing_bytes(transaction) to get the bytes to verify.
           Use verify() from crypto_utils.
        4. Total input value equals total output value.
        5. No output pays to an address in blocklist.

        Args:
            transaction: The transaction dict to validate.
            blocklist:   Set of blocklisted public key hex strings.

        Raises:
            ValueError: Describing which check failed.
        """
        raise NotImplementedError

    def append_block(
        self,
        transaction: dict,
        blocklist: set[str] | None = None,
    ) -> None:
        """
        Validate a transaction and, if valid, append it as a new block.

        The new block's prev_hash must equal the hash of the current chain tip.
        On failure, the chain and UTXO state must remain unmodified.

        Args:
            transaction: Transaction dict to include in the new block.
            blocklist:   Blocklisted addresses for AML enforcement.
                         Defaults to empty set if not provided.

        Raises:
            ValueError: If the transaction is invalid for any reason.
        """
        raise NotImplementedError
