"""
models.py - Core blockchain data model classes.

These classes make transaction, block, and blockchain structure explicit for
students while remaining compatible with existing dict/list-based utilities.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class TxInput:
    """A reference to a previously created transaction output."""

    prev_txid: str
    prev_out_idx: int
    signature: str | None

    def to_dict(self) -> dict:
        return {
            "prev_txid": self.prev_txid,
            "prev_out_idx": self.prev_out_idx,
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "TxInput":
        return cls(
            prev_txid=data["prev_txid"],
            prev_out_idx=data["prev_out_idx"],
            signature=data.get("signature"),
        )


@dataclass(frozen=True)
class TxOutput:
    """A newly created coin allocation."""

    value: int
    recipient: str

    def to_dict(self) -> dict:
        return {"value": self.value, "recipient": self.recipient}

    @classmethod
    def from_dict(cls, data: dict) -> "TxOutput":
        return cls(value=data["value"], recipient=data["recipient"])


@dataclass
class Transaction:
    """A transaction with one or more inputs and one or more outputs."""

    inputs: list[TxInput]
    outputs: list[TxOutput]

    def to_dict(self) -> dict:
        return {
            "inputs": [inp.to_dict() for inp in self.inputs],
            "outputs": [out.to_dict() for out in self.outputs],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Transaction":
        return cls(
            inputs=[TxInput.from_dict(inp) for inp in data.get("inputs", [])],
            outputs=[TxOutput.from_dict(out) for out in data.get("outputs", [])],
        )


@dataclass
class Block:
    """A block in the chain, linking to the previous block via prev_hash."""

    prev_hash: str | None
    transaction: Transaction

    def to_dict(self) -> dict:
        return {
            "prev_hash": self.prev_hash,
            "transaction": self.transaction.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Block":
        return cls(
            prev_hash=data.get("prev_hash"),
            transaction=Transaction.from_dict(data["transaction"]),
        )


@dataclass
class Blockchain:
    """An ordered list of blocks from genesis (index 0) to tip."""

    blocks: list[Block]

    def __iter__(self):
        return iter(self.blocks)

    def __len__(self) -> int:
        return len(self.blocks)

    def __getitem__(self, index: int) -> Block:
        return self.blocks[index]

    @property
    def tip(self) -> Block:
        if not self.blocks:
            raise ValueError("Blockchain is empty.")
        return self.blocks[-1]

    def append(self, block: Block) -> None:
        self.blocks.append(block)

    def to_list(self) -> list[dict]:
        return [block.to_dict() for block in self.blocks]

    @classmethod
    def from_list(cls, blocks: Iterable[dict]) -> "Blockchain":
        return cls([Block.from_dict(block) for block in blocks])

