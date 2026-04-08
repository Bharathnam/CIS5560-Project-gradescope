from __future__ import annotations

from models import Transaction


class SignedTransaction:
    """
    A signed transaction wrapping a Transaction with one signature per input.

    Attributes:
        transaction (Transaction): The transaction being signed.
        signatures (list): One signature per input, in the same order.
    """

    def __init__(self, transaction: Transaction, signatures: list) -> None:
        self.transaction = transaction
        self.signatures = signatures

    @classmethod
    def signtx(cls, transaction: Transaction, secret_keys: list[str]) -> "SignedTransaction":
        """
        Sign every input with the corresponding secret key and return a
        SignedTransaction.

        secret_keys[i] must be the hex-encoded private key of the owner of
        transaction.inputs[i].
        """
        raise NotImplementedError

    def check_signature(self, input_owners: list[str]) -> bool:
        """
        Verify each input's signature against the corresponding UTXO owners.

        input_owners[i] is the hex-encoded public key of the owner of input i.

        Returns True if all signatures are valid, False otherwise.
        Never raises.
        """
        raise NotImplementedError
