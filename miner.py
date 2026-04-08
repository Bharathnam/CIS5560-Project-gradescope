from __future__ import annotations

from models import Block, Blockchain, PublicKey

from chain_utils import compute_block_hash, compute_txid

from transaction import Transaction


class Miner:
    """
    A stateful miner that maintains a blockchain and its UTXO set.

    Attributes:
        chain (Blockchain): The chain of Block objects, genesis at index 0.
    """

    def __init__(self, genesis_block: Block) -> None:
        raise NotImplementedError

    def validate_transaction(self, signed_tx: Transaction, blocklist: set[PublicKey]) -> None:
        """
        Validate a signed transaction against the current UTXO set.

        Raises ValueError if any of the following hold:
          - Any input references a non-existent or already-spent UTXO
          - Duplicate input outpoints exist in the transaction
          - The sum of output values does not equal the sum of input values
          - Any output pays to a blocklisted address
          - The transaction is not authorized by the rightful owners of the inputs
        """
        raise NotImplementedError

    def append_block(self, signed_tx: Transaction, blocklist: set[PublicKey] | None = None) -> None:
        """
        Validate signed_tx and, if valid, append a new Block to self.chain.

        The new block's prev_hash must equal compute_block_hash(self.chain[-1]).
        Only the transaction is stored in the block — signatures are not persisted.
        If blocklist is None, treat it as an empty set (no AML check).
        Raises ValueError (unchanged chain) if the transaction is invalid.
        """
        raise NotImplementedError
