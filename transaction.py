from __future__ import annotations

from dataclasses import dataclass

from models import TxInput, TxOutput
from address import address, authkey


@dataclass
class Transaction:
    """
    A transaction: a list of inputs, a list of outputs, and whatever
    authorization data your scheme requires.

    The data model fields and serialization methods below are pre-implemented.
    Your task is to implement the two authorization methods at the bottom.

    You may add any additional attributes to store authorization data —
    for example, a list of signatures or MAC tags.  The only constraint is
    that authorization data must NOT be included in to_dict() output, so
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
    # Pre-implemented: data model and serialization — do not modify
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
