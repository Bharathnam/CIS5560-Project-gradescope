from __future__ import annotations

import json
import os

from crypto_utils import keygen, sign, verify, kdf, aes_encrypt, aes_decrypt
from chain_utils import parse_transaction, compute_txid, compute_block_hash
from models import Blockchain


class Wallet:
    """
    An in-memory wallet that manages a secp256k1 keypair and interacts
    with the blockchain.

    Attributes:
        secret_key (str): Hex-encoded 32-byte private key.
        public_key (str): Hex-encoded 33-byte compressed public key.
        head (str | None): SHA-256 hex hash of the last block this wallet
            scanned, or None if the wallet has never scanned a chain.
    """

    def __init__(self, secret_key: str, public_key: str, head: str | None = None) -> None:
        self.secret_key = secret_key
        self.public_key = public_key
        self.head = head

    # -----------------------------------------------------------------------
    # Pre-implemented accessors — do not modify
    # -----------------------------------------------------------------------

    def get_secret_key(self) -> str:
        return self.secret_key

    def get_public_key(self) -> str:
        return self.public_key

    def get_head(self) -> str | None:
        return self.head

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
        reconstruct the wallet (both private key and public key).

        Required fields: version, kdf, kdf_params, salt, nonce, ciphertext.
        """
        raise NotImplementedError

    def scan_for_coins(self, chain: Blockchain) -> list[dict]:
        """
        Scan new blocks in chain and return all UTXOs currently owned by this wallet.

        Each returned UTXO dict must contain at least:
            txid, out_idx, value, recipient

        If get_head() is not None, only blocks after the saved head are scanned.
        Raises ValueError if the saved head is not found in chain.
        Updates self.head to the hash of chain[-1] after scanning.
        """
        raise NotImplementedError

    def classify_coins_by_taint(
        self,
        chain: Blockchain,
        blocklist: set[str],
    ) -> dict:
        """
        Classify owned UTXOs as tainted or untainted given a blocklist.

        A coin is tainted if any output anywhere in its ancestry was paid to
        an address in blocklist.

        Returns:
            {"tainted": [<utxo>, ...], "untainted": [<utxo>, ...]}
        """
        raise NotImplementedError
