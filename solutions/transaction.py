"""
solutions/transaction.py — Reference implementation of transaction.py.

FOR INSTRUCTOR USE ONLY.  Do not distribute to students.

This implementation uses ECDSA (secp256k1, SHA-256) over the canonical JSON
of the full transaction (all inputs and all outputs).  This is one correct
answer; students may implement any scheme that satisfies the authorization
contract.  The Transaction stub deliberately leaves the authorization
representation open-ended.

Design of this reference scheme:
  - Each input is signed independently using the input owner's secret key.
  - The signing bytes are the UTF-8 canonical JSON of the complete transaction
    (all inputs and all outputs), so any modification invalidates every
    signature.
  - Authorization data is stored as self.signatures: list[Signature], one
    entry per input, in the same order as transaction.inputs.

Security properties provided by this scheme:
  - Input binding:   signing bytes include every prev_txid / prev_out_idx, so
                     substituting a different input invalidates the signature.
  - Output binding:  signing bytes include all outputs (value + recipient), so
                     redirecting a payment invalidates the signature.
  - Multi-sig:       each input is signed independently; each signature is
                     verified against the corresponding UTXO owner's public key.
"""

from __future__ import annotations

import json

from crypto_utils import sign, verify
from models import TransactionContents, PublicKey, SecretKey, Signature


class Transaction:
    """
    Reference Transaction using per-input ECDSA over canonical transaction JSON.

    This is one valid implementation of the open-ended Transaction contract.
    The authorization data is stored as self.signatures (one per input); other
    implementations may use a different representation entirely.
    """

    def __init__(self, transaction: TransactionContents, signatures: list[Signature]) -> None:
        self.transaction = transaction
        self.signatures = signatures

    @classmethod
    def authorize_tx(
        cls,
        transaction: TransactionContents,
        secret_keys: list[SecretKey],
    ) -> "Transaction":
        """
        Sign every input with the corresponding secret key.

        Signing bytes are the UTF-8 encoded canonical JSON of the complete
        transaction (all inputs and all outputs).  Because the signing bytes
        cover the full input/output structure, any modification to either
        will cause verification to fail.
        """
        msg = json.dumps(
            transaction.to_dict(), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        signatures = [Signature(sign(sk, msg)) for sk in secret_keys]
        return cls(transaction, signatures)

    def check_authorization(self, input_owners: list[PublicKey]) -> bool:
        """
        Verify each input's signature against the corresponding UTXO owner.

        Returns False (never raises) if:
          - the number of signatures does not match the number of inputs, or
          - the number of input_owners does not match the number of inputs, or
          - any individual verify() call returns False.
        """
        inputs = self.transaction.inputs
        if (
            len(self.signatures) != len(inputs)
            or len(input_owners) != len(inputs)
        ):
            return False
        msg = json.dumps(
            self.transaction.to_dict(), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        for sig, owner_pk in zip(self.signatures, input_owners):
            if not verify(owner_pk, msg, sig):
                return False
        return True
