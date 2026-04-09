"""
solutions/transaction.py — Reference implementation of transaction.py.

FOR INSTRUCTOR USE ONLY.  Do not distribute to students.

This implementation uses the SignScheme (secp256k1 ECDSA, SHA-256) to
authorize transactions.  This is one correct answer; students may use
MacScheme or any other scheme that satisfies the authorization contract.

Design of this reference scheme
--------------------------------
- Each input is signed independently using the input owner's authkey.
- The signing bytes are the UTF-8 canonical JSON of the core transaction
  contents (txinputs and txoutputs only), assembled locally — NOT via
  self.to_dict() — to avoid a circular dependency where signatures would
  be included in the data being signed.
- Authorization data is stored as self.signatures: list[Signature], one
  entry per input, in the same order as txinputs.
- to_dict() is overridden to include signatures so they are persisted when
  the chain is saved; from_dict() is overridden to restore them on load.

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
        """Serialize the full transaction including ECDSA signatures."""
        return {
            "txinputs": [inp.to_dict() for inp in self.txinputs],
            "txoutputs": [out.to_dict() for out in self.txoutputs],
            "signatures": [str(sig) for sig in self.signatures],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Transaction":
        """Reconstruct a Transaction including its ECDSA signatures."""
        tx = cls(
            txinputs=[TxInput.from_dict(inp) for inp in data.get("txinputs", [])],
            txoutputs=[TxOutput.from_dict(out) for out in data.get("txoutputs", [])],
        )
        tx.signatures = [Signature(s) for s in data.get("signatures", [])]
        return tx

    def _signing_bytes(self) -> bytes:
        """
        Canonical signing bytes: the UTF-8 JSON of txinputs and txoutputs only.

        Assembled locally (not via self.to_dict()) so that signatures are never
        included in the data being signed, regardless of how to_dict() is overridden.
        """
        core = {
            "txinputs": [inp.to_dict() for inp in self.txinputs],
            "txoutputs": [out.to_dict() for out in self.txoutputs],
        }
        return json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def authorize_tx(self, authkeys: list[authkey]) -> None:
        """
        Sign every input with the corresponding authkey, storing signatures in-place.

        Signing bytes cover txinputs and txoutputs only (not signatures), so any
        modification to inputs or outputs invalidates every signature.
        """
        msg = self._signing_bytes()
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
        msg = self._signing_bytes()
        for sig, owner_addr in zip(self.signatures, input_addresses):
            if not SignScheme.verify(address(owner_addr), msg, sig):
                return False
        return True
