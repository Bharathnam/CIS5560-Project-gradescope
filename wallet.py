"""
wallet.py — Wallet implementation for the CIS 5560 blockchain project.

YOUR TASK: implement every method marked with `raise NotImplementedError`.

You may import anything from crypto_utils and chain_utils.
You may also use the Python standard library (json, os, etc.).
Do NOT add third-party dependencies.

Wallet file format (JSON dict):
    {
        "version":    1,
        "kdf":        "scrypt",
        "kdf_params": {"n": 16384, "r": 8, "p": 1},
        "salt":       "<16-byte hex>",
        "nonce":      "<12-byte hex>",
        "ciphertext": "<AES-GCM ciphertext + 16-byte tag, hex>"
    }
"""

import json
import os

from crypto_utils import keygen, sign, verify, kdf, aes_encrypt, aes_decrypt
from chain_utils import parse_transaction, compute_txid, compute_signing_bytes, compute_block_hash


class Wallet:
    """
    An in-memory wallet that manages a secp256k1 keypair and interacts
    with the blockchain.

    Attributes:
        secret_key (str): Hex-encoded 32-byte private key.
        public_key (str): Hex-encoded 33-byte compressed public key.
        head (str | None): Hash of the last block this wallet has scanned,
            or None if the wallet has never scanned a chain.
    """

    def __init__(self, secret_key: str, public_key: str, head: str | None = None) -> None:
        """
        Args:
            secret_key: Hex-encoded 32-byte private key.
            public_key: Hex-encoded 33-byte compressed public key.
            head: Hash of the last block this wallet has scanned, or None.
        """
        self.secret_key = secret_key
        self.public_key = public_key
        self.head = head

    # -----------------------------------------------------------------------
    # Factory constructors
    # -----------------------------------------------------------------------

    @classmethod
    def create(cls, passphrase: str) -> "Wallet":
        """
        Create a brand-new wallet with a freshly generated keypair.

        Args:
            passphrase: The user's passphrase (for save() calls).

        Returns:
            A new Wallet instance.
        """
        raise NotImplementedError

    @classmethod
    def load(cls, wallet_file: dict, passphrase: str) -> "Wallet":
        """
        Load a wallet from an encrypted wallet file dict.

        Args:
            wallet_file: Dict as returned by Wallet.save().
            passphrase:  The user's passphrase.

        Returns:
            A Wallet instance with the stored keys.

        Raises:
            ValueError: If the passphrase is wrong or the file is malformed.
        """
        raise NotImplementedError

    # -----------------------------------------------------------------------
    # Persistence
    # -----------------------------------------------------------------------

    def save(self, passphrase: str) -> dict:
        """
        Encrypt the wallet and return a wallet file dict.

        Each call must produce a fresh random salt so two saves with the same
        passphrase produce different ciphertexts.

        Args:
            passphrase: The passphrase to protect the saved wallet.

        Returns:
            A wallet file dict (see module docstring for format).
        """
        raise NotImplementedError

    # -----------------------------------------------------------------------
    # Blockchain interaction
    # -----------------------------------------------------------------------

    def scan_for_coins(self, chain: list[dict]) -> list[dict]:
        """
        Scan the blockchain incrementally and return this wallet's UTXOs.

        On each call the wallet processes only blocks it has not seen before,
        using self.head (the hash of the last processed block) to find the
        resume point. If self.head is None, scanning starts from genesis.

        Scanning must be efficient: locating the saved head should be O(diff)
        where diff is the number of new blocks, not O(chain length).

        After scanning, self.head is updated to the hash of chain[-1].

        Args:
            chain: Ordered list of block dicts (genesis first).

        Returns:
            List of UTXO dicts currently owned by this wallet. Each dict
            contains at least: txid, out_idx, value, recipient.

        Raises:
            ValueError: If self.head is set but not found anywhere in chain.
        """
        raise NotImplementedError

    def classify_coins_by_taint(
        self,
        chain: list[dict],
        blocklist: set[str],
    ) -> dict:
        """
        Classify each owned UTXO as tainted or untainted.

        A UTXO is TAINTED if any output in its full ancestry (recursively
        following transaction inputs back to genesis) was ever paid to an
        address in blocklist. Otherwise it is UNTAINTED.

        Classification must be efficient for repeated calls: if the blocklist
        has not changed since the last call, no ancestry traversal should be
        needed. Updates to the blocklist should trigger re-examination only
        for coins whose status may have changed.

        Args:
            chain:     Ordered list of block dicts (genesis first).
            blocklist: Set of blocklisted public key hex strings.

        Returns:
            {
                "tainted":   [<utxo_dict>, ...],
                "untainted": [<utxo_dict>, ...]
            }
        """
        raise NotImplementedError
