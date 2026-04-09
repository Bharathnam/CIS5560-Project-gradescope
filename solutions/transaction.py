"""
solutions/transaction.py — Reference implementation of transaction.py.

FOR INSTRUCTOR USE ONLY.  Do not distribute to students.

This implementation uses the SignScheme (secp256k1 ECDSA, SHA-256) to
authorize transactions.  This is one correct answer; students may use
MacScheme or any other scheme that satisfies the authorization contract.

Design of this reference scheme
--------------------------------
- Each input is signed independently using the input owner's authkey.
- The signing bytes are the UTF-8 canonical JSON of the complete transaction
  (all txinputs and txoutputs), so any modification invalidates every signature.
- Authorization data is stored as self.signatures: list[str], one entry per
  input, in the same order as txinputs.

Security properties
-------------------
- Input binding:  signing bytes include every prev_txid / prev_out_idx.
- Output binding: signing bytes include all outputs (value + recipient).
- Multi-sig:      each input is signed independently by its rightful owner.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from crypto_utils import SignScheme, Signature
from models import TxInput, TxOutput
from address import address, authkey


@dataclass
class Transaction:
    """
    Reference Transaction using per-input ECDSA (SignScheme) over the canonical
    JSON of the full transaction.

    Authorization data is stored as self.signatures (one hex signature per
    input).  Other implementations may use a different representation entirely.
    """

    txinputs: list[TxInput]
    txoutputs: list[TxOutput]
    signatures: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "txinputs": [inp.to_dict() for inp in self.txinputs],
            "txoutputs": [out.to_dict() for out in self.txoutputs],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Transaction":
        return cls(
            txinputs=[TxInput.from_dict(inp) for inp in data.get("txinputs", [])],
            txoutputs=[TxOutput.from_dict(out) for out in data.get("txoutputs", [])],
        )

    def to_full_dict(self) -> dict:
        """Serialize the full transaction including ECDSA signatures."""
        d = self.to_dict()
        d["signatures"] = [str(sig) for sig in self.signatures]
        return d

    @classmethod
    def from_full_dict(cls, data: dict) -> "Transaction":
        """Reconstruct a Transaction including its ECDSA signatures."""
        tx = cls.from_dict(data)
        tx.signatures = [Signature(s) for s in data.get("signatures", [])]
        return tx

    def authorize_tx(self, authkeys: list[authkey]) -> None:
        """
        Sign every input with the corresponding authkey, storing signatures in-place.

        Signing bytes are the UTF-8 encoded canonical JSON of the complete
        transaction (txinputs and txoutputs).  Because the signing bytes cover
        the full input/output structure, any modification to either will cause
        verification to fail.
        """
        msg = json.dumps(
            self.to_dict(), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        self.signatures = [
            Signature(SignScheme.sign(authkey(ak), msg)) for ak in authkeys
        ]

    def check_authorization(self, input_addresses: list[address]) -> bool:
        """
        Verify each input's signature against the corresponding owner address.

        Returns False (never raises) if:
          - the number of signatures does not match the number of inputs, or
          - the number of input_addresses does not match the number of inputs, or
          - any individual SignScheme.verify() call returns False.
        """
        if (
            len(self.signatures) != len(self.txinputs)
            or len(input_addresses) != len(self.txinputs)
        ):
            return False
        msg = json.dumps(
            self.to_dict(), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        for sig, owner_addr in zip(self.signatures, input_addresses):
            if not SignScheme.verify(address(owner_addr), msg, sig):
                return False
        return True
