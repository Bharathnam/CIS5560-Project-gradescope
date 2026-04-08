"""
solutions/miner.py — Reference implementation of miner.py.

FOR INSTRUCTOR USE ONLY. Do not distribute to students.
"""

from __future__ import annotations

from chain_utils import parse_transaction, compute_block_hash, compute_txid
from models import Block, Blockchain, TransactionContents, PublicKey
from transaction import Transaction


class Miner:
    """
    A stateful miner that maintains a blockchain and its UTXO set.

    Attributes:
        chain (Blockchain): The chain of Block objects, genesis at index 0.
    """

    def __init__(self, genesis_block: Block) -> None:
        """
        DATA STRUCTURE CHOICE:
            We use Python's built-in dict with tuple keys (txid: str, out_idx: int).

            Why this is safe against hash-flooding DoS:
            Since Python 3.3, the hash seed for str, bytes, and datetime objects is
            randomised at interpreter startup (PYTHONHASHSEED). An adversary who
            cannot predict the hash seed cannot craft txid strings that all map to
            the same bucket, so worst-case behaviour cannot be forced from outside.
            Average-case dict operations are O(1); lookup by outpoint is O(1).

            Alternative: a balanced BST (e.g., a sorted list + bisect, or a
            third-party sortedcontainers.SortedDict) gives O(log n) worst-case
            regardless of key values, at the cost of higher constant factors.
        """
        self.chain: Blockchain = Blockchain([genesis_block])
        tx = parse_transaction(genesis_block)
        txid = compute_txid(tx)
        self.utxo_set: dict[tuple[str, int], dict] = {}
        for i, output in enumerate(tx.outputs):
            self.utxo_set[(txid, i)] = {
                "value": output.value,
                "recipient": output.recipient,
            }

    def _apply_transaction(self, transaction: TransactionContents) -> None:
        txid = compute_txid(transaction)

        # Remove consumed outpoints.
        for inp in transaction.inputs:
            key = (inp.prev_txid, inp.prev_out_idx)
            del self.utxo_set[key]

        # Insert new outpoints.
        for i, output in enumerate(transaction.outputs):
            self.utxo_set[(txid, i)] = {
                "value": output.value,
                "recipient": output.recipient,
            }

    def validate_transaction(
        self,
        signed_tx: Transaction,
        blocklist: set[PublicKey],
    ) -> None:
        transaction = signed_tx.transaction
        inputs = transaction.inputs
        outputs = transaction.outputs

        # 1. No duplicate input outpoints.
        input_keys = [(inp.prev_txid, inp.prev_out_idx) for inp in inputs]
        if len(input_keys) != len(set(input_keys)):
            raise ValueError("Transaction contains duplicate input outpoints.")

        # 2. All inputs reference existing UTXOs; collect owners and total value.
        input_owners: list[PublicKey] = []
        input_total = 0
        for inp in inputs:
            key = (inp.prev_txid, inp.prev_out_idx)
            if key not in self.utxo_set:
                raise ValueError(
                    f"Input references nonexistent or already-spent UTXO: "
                    f"txid={inp.prev_txid[:16]}... idx={inp.prev_out_idx}"
                )
            utxo = self.utxo_set[key]
            input_owners.append(utxo["recipient"])
            input_total += utxo["value"]

        # 3. Authorization — treated as a complete black box.
        #    The miner does not inspect signing internals; it only calls
        #    check_authorization() with the list of UTXO owners.
        if not signed_tx.check_authorization(input_owners):
            raise ValueError("Authorization check failed.")

        # 4. Value conservation.
        output_total = sum(out.value for out in outputs)
        if input_total != output_total:
            raise ValueError(
                f"Value not conserved: input sum={input_total}, output sum={output_total}."
            )

        # 5. AML: no output may pay to a blocklisted address.
        for out in outputs:
            if out.recipient in blocklist:
                raise ValueError(
                    f"AML violation: output pays to blocklisted address "
                    f"{out.recipient[:16]}..."
                )

    def append_block(
        self,
        signed_tx: Transaction,
        blocklist: set[PublicKey] | None = None,
    ) -> None:
        if blocklist is None:
            blocklist = set()

        # Raises ValueError if invalid — let it propagate unchanged.
        self.validate_transaction(signed_tx, blocklist)

        transaction = signed_tx.transaction
        prev_hash = compute_block_hash(self.chain[-1])
        # Blocks store only the transaction — signatures are not persisted.
        new_block = Block(prev_hash=prev_hash, transaction=transaction)

        self.chain.append(new_block)
        self._apply_transaction(transaction)
