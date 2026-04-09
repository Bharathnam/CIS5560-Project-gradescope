from __future__ import annotations

from dataclasses import dataclass

from models import TxInput, TxOutput
from address import address, authkey


@dataclass
class Transaction:
    """
    A transaction: a list of inputs, a list of outputs, and whatever
    authorization data your scheme requires.

    The core data model fields and serialization methods (to_dict, from_dict)
    are pre-implemented — do not modify them.  Your tasks are:
      1. Implement authorize_tx and check_authorization (required).
      2. Override to_full_dict and from_full_dict so that
         authorization data survives save_chain / parse_chain round-trips.

    You may add any additional attributes to store authorization data —
    for example, a list of signatures or MAC tags.  The only constraint is
    that authorization data must NOT be included in the provided to_dict() output, so
    that txids remain stable regardless of how a transaction was authorized.

    Implementation note — two valid approaches for storing authorization data:
      (a) Assign it directly on self inside authorize_tx() (e.g.
          ``self.my_field = ...``).  No class-level declaration needed.
      (b) Declare it as a dataclass field above.  If you do this, the field
          must have a default value (e.g. ``field(default_factory=...)``)
          so that from_dict(), which calls cls(txinputs=..., txoutputs=...),
          continues to work without passing your additional field.

    Usage pattern:
        tx = Transaction(txinputs=[...], txoutputs=[...])
        tx.authorize_tx([authkey1, authkey2, ...])
        # tx is now ready to submit to the validator
    """

    txinputs: list[TxInput]
    txoutputs: list[TxOutput]

    # -----------------------------------------------------------------------
    # Pre-implemented: core data model — do not modify
    # -----------------------------------------------------------------------

    def to_dict(self) -> dict:
        """Serialize txinputs and txoutputs only (no authorization data)."""
        return {
            "txinputs": [inp.to_dict() for inp in self.txinputs],
            "txoutputs": [out.to_dict() for out in self.txoutputs],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Transaction":
        """Deserialize from a dict produced by to_dict()."""
        return cls(
            txinputs=[TxInput.from_dict(inp) for inp in data.get("txinputs", [])],
            txoutputs=[TxOutput.from_dict(out) for out in data.get("txoutputs", [])],
        )

    # -----------------------------------------------------------------------
    # Override to persist authorization data to disk
    # The defaults below fall back to to_dict / from_dict, which means auth
    # data is NOT saved.  Override both methods to include your auth fields.
    # -----------------------------------------------------------------------

    def to_full_dict(self) -> dict:
        """
        Return a dict containing the full transaction including authorization
        data (e.g., signatures or MAC tags). Called by Block.to_dict() when
        persisting the chain to disk.

        Requirements:
          - Must include everything in to_dict() (txinputs, txoutputs).
          - Must also include your authorization fields (e.g., self.signatures).
          - from_full_dict() must be able to reconstruct a transaction that
            passes check_authorization() from this dict.

        Note: This dict is NOT used for txid computation — to_dict() is.
        Default: returns to_dict() only (no auth persisted until you override).
        """
        return self.to_dict()

    @classmethod
    def from_full_dict(cls, data: dict) -> "Transaction":
        """
        Reconstruct a Transaction including its authorization data from a dict
        produced by to_full_dict(). Called by Block.from_dict() when loading
        a chain from disk.

        Requirements:
          - Must reconstruct txinputs and txoutputs (as from_dict() does).
          - Must also restore your authorization fields so that
            check_authorization() returns True on the result.
          - Use data.get("your_field", default) to handle old chain files
            that predate this field.

        Default: returns from_dict() result only (no auth restored until you override).
        """
        return cls.from_dict(data)

    # -----------------------------------------------------------------------
    # To implement
    # -----------------------------------------------------------------------

    def authorize_tx(self, authkeys: list[authkey]) -> None:
        """
        Attach authorization data to this transaction in-place.

        authkeys[i] is the authkey of the owner of self.txinputs[i].

        Compute whatever authorization data your scheme requires and store it
        as attributes on self. After this call, check_authorization must return
        True when passed the matching list of addresses.
        """
        raise NotImplementedError

    def check_authorization(self, input_addresses: list[address]) -> bool:
        """
        Return True if this transaction is validly authorized for the given
        input owners, False otherwise.

        input_addresses[i] is the address of the owner of txinputs[i].

        Never raises; return False for any authorization failure including
        mismatched counts, invalid data, or wrong keys.
        """
        raise NotImplementedError
