"""
wallet.py — Wallet implementation for the CIS 5560 blockchain project.

YOUR TASK: implement every function marked with `raise NotImplementedError`.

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

Wallet state (in-memory dict, NOT written to disk as-is):
    {
        "secret_key": "<32-byte hex>",
        "public_key": "<33-byte hex>"
    }
"""

import json
import os

from crypto_utils import keygen, sign, verify, kdf, aes_encrypt, aes_decrypt
from chain_utils import parse_transaction, compute_txid, compute_signing_bytes


# ---------------------------------------------------------------------------
# Key management and wallet file
# ---------------------------------------------------------------------------

def wallet_create(passphrase: str) -> dict:
    """
    Create a new wallet.

    Steps:
    1. Generate one fresh secp256k1 keypair using keygen().
    2. Serialize the keypair as a JSON plaintext:
           {"secret_key": "<hex>", "public_key": "<hex>"}
    3. Derive an AES key from passphrase using kdf() with a fresh random salt
       (16 bytes from os.urandom).
    4. Encrypt the plaintext using aes_encrypt().
    5. Return the wallet file dict with the fields shown in the module docstring.

    Args:
        passphrase: The user's passphrase string.

    Returns:
        A wallet file dict (suitable for json.dumps).
    """
    raise NotImplementedError


def wallet_open(wallet_file: dict, passphrase: str) -> dict:
    """
    Open an existing wallet file and return the in-memory wallet state.

    Steps:
    1. Extract salt, nonce, and ciphertext from wallet_file.
    2. Re-derive the AES key from passphrase and salt using kdf().
    3. Decrypt the ciphertext using aes_decrypt().
    4. Parse the plaintext JSON and return it as the wallet state dict.

    Args:
        wallet_file: A wallet file dict (as returned by wallet_create or
                     wallet_save).
        passphrase:  The user's passphrase.

    Returns:
        Wallet state dict: {"secret_key": "<hex>", "public_key": "<hex>"}

    Raises:
        ValueError: If the passphrase is wrong or the file is malformed.
    """
    raise NotImplementedError


def wallet_save(wallet_state: dict, passphrase: str) -> dict:
    """
    Re-encrypt a wallet state and return it as a wallet file dict.

    This is the inverse of wallet_open: take an in-memory wallet_state,
    encrypt it, and return a fresh wallet file dict (with a new random salt
    and nonce).

    Args:
        wallet_state: Dict with keys "secret_key" and "public_key" (hex strings).
        passphrase:   The passphrase to protect the wallet.

    Returns:
        A wallet file dict (suitable for json.dumps).
    """
    raise NotImplementedError


# ---------------------------------------------------------------------------
# Scanning for owned coins
# ---------------------------------------------------------------------------

def wallet_scan_for_coins(chain: list[dict], wallet_state: dict) -> list[dict]:
    """
    Scan the blockchain and return the wallet's current unspent outputs.

    Strategy:
    - Walk every block in the chain from genesis to tip.
    - For each transaction, check every output: if output["recipient"] matches
      the wallet's public key, record it as a candidate UTXO.
    - For each transaction, check every input: if the input spends a candidate
      UTXO (i.e., prev_txid + prev_out_idx matches one we recorded), remove it.
    - Return whatever candidates remain (those are the wallet's current UTXOs).

    Args:
        chain:        Ordered list of block dicts (genesis first).
        wallet_state: In-memory wallet state from wallet_open().

    Returns:
        List of UTXO dicts, each with:
            {
                "txid":      <str>,   # txid of the transaction containing this output
                "out_idx":   <int>,   # index in that transaction's outputs list
                "value":     <int>,   # coin value
                "recipient": <str>    # public key hex (equals wallet's public_key)
            }
    """
    raise NotImplementedError


# ---------------------------------------------------------------------------
# Retroactive AML / taint classification
# ---------------------------------------------------------------------------

def wallet_classify_coins_by_taint(
    chain: list[dict],
    owned_utxos: list[dict],
    blocklist: set[str],
) -> dict:
    """
    Classify each owned UTXO as tainted or untainted.

    A UTXO is TAINTED if any output in its full ancestry was ever paid to a
    blocklisted address. "Ancestry" means: follow the inputs of the transaction
    that produced this UTXO back to the outputs they spent, then follow those
    transactions' inputs, and so on recursively, all the way back to genesis.

    A UTXO is UNTAINTED if none of its ancestors (including itself) was paid
    to a blocklisted address.

    Hint: build a txid → transaction lookup dict first, then implement a
    recursive (or iterative) traversal.

    Args:
        chain:       Ordered list of block dicts (genesis first).
        owned_utxos: List of UTXO dicts from wallet_scan_for_coins().
        blocklist:   Set of blocklisted public key hex strings.

    Returns:
        {
            "tainted":   [<utxo_dict>, ...],
            "untainted": [<utxo_dict>, ...]
        }
    """
    raise NotImplementedError
