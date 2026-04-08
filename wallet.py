from __future__ import annotations

import json
import os

from crypto_utils import keygen, sign, verify, kdf, aes_encrypt, aes_decrypt
from chain_utils import parse_transaction, compute_txid, compute_block_hash
from models import Blockchain, SecretKey, PublicKey
from transaction import Transaction


class Wallet:
    """
    An in-memory wallet that manages a secp256k1 keypair and interacts
    with the blockchain.

    Attributes:
        secret_key (SecretKey): Hex-encoded 32-byte private key (64 characters).
        public_key (PublicKey): Hex-encoded 33-byte compressed public key (66 characters).

    You may add any additional internal state that your design requires.
    """

    def __init__(
        self,
        secret_key: SecretKey,
        public_key: PublicKey,
    ) -> None:
        self.secret_key = secret_key
        self.public_key = public_key

    # -----------------------------------------------------------------------
    # Pre-implemented accessors — do not modify
    # -----------------------------------------------------------------------

    def get_secret_key(self) -> SecretKey:
        return self.secret_key

    def get_public_key(self) -> PublicKey:
        return self.public_key

    # -----------------------------------------------------------------------
    # Methods to implement
    # -----------------------------------------------------------------------

    @classmethod
    def create(cls) -> "Wallet":
        """Generate a fresh secp256k1 keypair and return a new Wallet."""
        raise NotImplementedError

    @classmethod
    def load(cls, wallet_file: dict, passphrase: str) -> "Wallet":
        """
        Decrypt and reconstruct a Wallet from a saved wallet file dict.
        Raises ValueError for wrong passphrase or malformed file.
        """
        raise NotImplementedError

    def save(self, passphrase: str) -> dict:
        """
        Encrypt the wallet's key material with passphrase and return a wallet
        file dict. The ciphertext must contain enough information to fully
        recover the wallet's keypair in a new session.

        Required fields: version, kdf, kdf_params, salt, nonce, ciphertext.
        """
        raise NotImplementedError

    def scan_for_coins(self, chain: Blockchain) -> list[dict]:
        """
        Scan the blockchain and return all UTXOs currently owned by this wallet.

        Each returned UTXO dict must contain at least:
            txid, out_idx, value, recipient

        An output is owned by this wallet if output.recipient == self.get_public_key().
        An output is unspent if no later transaction in the chain claims it as an input.

        If the provided chain is empty, return an empty list.

        This method may be called multiple times as the chain grows. When called
        more than once, the newly supplied chain must be an extension of the chain
        this wallet has previously processed — that is, the new chain must be the
        old chain with zero or more additional blocks appended at the end. If the
        provided chain is not an extension of the previously seen chain, raise
        ValueError.

        Think carefully about how to handle repeated calls on chain extensions
        efficiently — naively rescanning the entire chain each time will not
        meet the efficiency requirements of the grading suite.
        """
        raise NotImplementedError

    def classify_coins_by_taint(
        self,
        chain: Blockchain,
        blocklist: set[PublicKey],
    ) -> dict:
        """
        Classify owned UTXOs as tainted or untainted given a blocklist.

        A coin is tainted if any output anywhere in its ancestry was paid to
        an address in blocklist. Ancestry is determined by recursively following
        transaction inputs back to genesis.

        scan_for_coins will always be called before this method.

        Returns:
            {"tainted": [<utxo>, ...], "untainted": [<utxo>, ...]}

        Think carefully about how to handle repeated calls with the same or
        a changing blocklist efficiently — redundant traversal will not meet
        the efficiency requirements of the grading suite.
        """
        raise NotImplementedError

    def create_transaction(
        self,
        recipients: list[PublicKey],
        values: list[int],
    ) -> Transaction:
        """
        Construct and authorize a transaction paying each recipient the
        corresponding value, funded from this wallet's available UTXOs.

        scan_for_coins will always be called before this method.

        Steps:
          1. Sum the requested values to find the total payment amount.
          2. Select enough of this wallet's UTXOs to cover the total.
          3. If the selected inputs exceed the total, add a change output
             back to this wallet for the difference.
          4. Construct a TransactionContents with the chosen inputs and all
             outputs (recipients + change if needed).
          5. Authorize the transaction using this wallet's secret key.
          6. Return the fully authorized Transaction.

        Raises ValueError if the wallet's available balance is insufficient
        to cover the requested total.
        """
        raise NotImplementedError
