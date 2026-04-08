from __future__ import annotations

from models import TransactionContents, PublicKey, SecretKey


class Transaction:
    """
    A transaction that has been authorized by its rightful owners.

    Attributes:
        transaction (TransactionContents): The transaction contents (inputs and
            outputs).  This is the core of the transaction; it is what gets
            committed to the blockchain and what determines where value flows.

    You may add any additional attributes needed to represent authorization.
    For example, you might store one authorization token per input, or a single
    aggregate proof — the design is intentionally left open.  Signature-based
    schemes are one valid approach, but you are not required to use them.
    """

    def __init__(self, transaction: TransactionContents) -> None:
        self.transaction = transaction
        # Add any additional fields required by your authorization scheme here.

    @classmethod
    def authorize_tx(
        cls,
        transaction: TransactionContents,
        secret_keys: list[SecretKey],
    ) -> "Transaction":
        """
        Produce an authorized Transaction from the given TransactionContents.

        secret_keys[i] is the secret key of the owner of transaction.inputs[i].

        Compute whatever authorization data your scheme requires, attach it to
        the returned Transaction object, and return it.
        """
        raise NotImplementedError

    def check_authorization(self, input_owners: list[PublicKey]) -> bool:
        """
        Return True if this transaction is validly authorized for the given
        input owners, False otherwise.

        input_owners[i] is the public key of the owner of input i.

        Never raises; return False for any authorization failure including
        mismatched counts, invalid data, or wrong keys.
        """
        raise NotImplementedError
