"""
solutions/miner.py — Reference implementation of miner.py.

FOR INSTRUCTOR USE ONLY. Do not distribute to students.
"""

from __future__ import annotations

from crypto_utils import verify
from chain_utils import parse_transaction, compute_block_hash, compute_txid, compute_signing_bytes


def _as_block_dict(block: dict) -> dict:
    """Accept either a block dict or a Block-like object with to_dict()."""
    if hasattr(block, "to_dict"):
        block = block.to_dict()
    if not isinstance(block, dict):
        raise ValueError("Block must be a dict or Block-compatible object.")
    return block


def _as_transaction_dict(transaction: dict) -> dict:
    """Accept either a transaction dict or a Transaction-like object with to_dict()."""
    if hasattr(transaction, "to_dict"):
        transaction = transaction.to_dict()
    if not isinstance(transaction, dict):
        raise ValueError("Transaction must be a dict or Transaction-compatible object.")
    return transaction


class Miner:
    """
    A stateful miner that maintains a blockchain and its UTXO set.

    Attributes:
        chain (list[dict]):   The chain of block dicts, genesis at index 0.
        utxo_set (dict):      Current UTXO set.
                              Keys:   (txid: str, out_idx: int)
                              Values: {"value": int, "recipient": str}
    """

    def __init__(self, genesis_block: dict) -> None:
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
        genesis_block = _as_block_dict(genesis_block)
        self.chain: list[dict] = [genesis_block]
        tx = parse_transaction(genesis_block)
        txid = compute_txid(tx)
        self.utxo_set: dict[tuple[str, int], dict] = {}
        for i, output in enumerate(tx["outputs"]):
            self.utxo_set[(txid, i)] = {
                "value": output["value"],
                "recipient": output["recipient"],
            }

    def _apply_transaction(self, transaction: dict) -> None:
        transaction = _as_transaction_dict(transaction)
        txid = compute_txid(transaction)

        # Remove consumed outpoints.
        for inp in transaction["inputs"]:
            key = (inp["prev_txid"], inp["prev_out_idx"])
            del self.utxo_set[key]

        # Insert new outpoints.
        for i, output in enumerate(transaction["outputs"]):
            self.utxo_set[(txid, i)] = {
                "value": output["value"],
                "recipient": output["recipient"],
            }

    def validate_transaction(
        self,
        transaction: dict,
        blocklist: set[str],
    ) -> None:
        transaction = _as_transaction_dict(transaction)
        inputs = transaction.get("inputs", [])
        outputs = transaction.get("outputs", [])

        # 1. No duplicate input outpoints.
        input_keys = [(inp["prev_txid"], inp["prev_out_idx"]) for inp in inputs]
        if len(input_keys) != len(set(input_keys)):
            raise ValueError("Transaction contains duplicate input outpoints.")

        # Signing bytes are the same for every input in this transaction.
        signing_bytes = compute_signing_bytes(transaction)

        input_total = 0
        for inp in inputs:
            key = (inp["prev_txid"], inp["prev_out_idx"])

            # 2. Input must reference an existing UTXO.
            if key not in self.utxo_set:
                raise ValueError(
                    f"Input references nonexistent or already-spent UTXO: "
                    f"txid={inp['prev_txid'][:16]}... idx={inp['prev_out_idx']}"
                )

            utxo = self.utxo_set[key]

            # 3. Valid ECDSA signature from the UTXO owner.
            if not verify(utxo["recipient"], signing_bytes, inp["signature"]):
                raise ValueError(
                    f"Invalid signature for input: "
                    f"txid={inp['prev_txid'][:16]}... idx={inp['prev_out_idx']}"
                )

            input_total += utxo["value"]

        # 4. Value conservation.
        output_total = sum(out["value"] for out in outputs)
        if input_total != output_total:
            raise ValueError(
                f"Value not conserved: input sum={input_total}, output sum={output_total}."
            )

        # 5. AML: no output may pay to a blocklisted address.
        for out in outputs:
            if out["recipient"] in blocklist:
                raise ValueError(
                    f"AML violation: output pays to blocklisted address "
                    f"{out['recipient'][:16]}..."
                )

    def append_block(
        self,
        transaction: dict,
        blocklist: set[str] | None = None,
    ) -> None:
        transaction = _as_transaction_dict(transaction)
        if blocklist is None:
            blocklist = set()

        # Raises ValueError if invalid — let it propagate.
        self.validate_transaction(transaction, blocklist)

        prev_hash = compute_block_hash(self.chain[-1])
        new_block = {"prev_hash": prev_hash, "transaction": transaction}

        self.chain.append(new_block)
        self._apply_transaction(transaction)
