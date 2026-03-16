"""
solutions/wallet.py — Reference implementation of wallet.py.

FOR INSTRUCTOR USE ONLY. Do not distribute to students.
"""

import json
import os

from crypto_utils import keygen, sign, verify, kdf, aes_encrypt, aes_decrypt
from chain_utils import parse_transaction, compute_txid, compute_signing_bytes


def wallet_create(passphrase: str) -> dict:
    sk_hex, pk_hex = keygen()
    salt_hex = os.urandom(16).hex()
    key = kdf(passphrase, salt_hex)
    plaintext = json.dumps(
        {"secret_key": sk_hex, "public_key": pk_hex},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    nonce_hex, ciphertext_hex = aes_encrypt(key, plaintext)
    return {
        "version": 1,
        "kdf": "scrypt",
        "kdf_params": {"n": 16384, "r": 8, "p": 1},
        "salt": salt_hex,
        "nonce": nonce_hex,
        "ciphertext": ciphertext_hex,
    }


def wallet_open(wallet_file: dict, passphrase: str) -> dict:
    salt_hex = wallet_file["salt"]
    nonce_hex = wallet_file["nonce"]
    ciphertext_hex = wallet_file["ciphertext"]
    key = kdf(passphrase, salt_hex)
    plaintext = aes_decrypt(key, nonce_hex, ciphertext_hex)
    return json.loads(plaintext.decode("utf-8"))


def wallet_save(wallet_state: dict, passphrase: str) -> dict:
    salt_hex = os.urandom(16).hex()
    key = kdf(passphrase, salt_hex)
    plaintext = json.dumps(
        {"secret_key": wallet_state["secret_key"], "public_key": wallet_state["public_key"]},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    nonce_hex, ciphertext_hex = aes_encrypt(key, plaintext)
    return {
        "version": 1,
        "kdf": "scrypt",
        "kdf_params": {"n": 16384, "r": 8, "p": 1},
        "salt": salt_hex,
        "nonce": nonce_hex,
        "ciphertext": ciphertext_hex,
    }


def wallet_scan_for_coins(chain: list[dict], wallet_state: dict) -> list[dict]:
    my_pk = wallet_state["public_key"]

    # Map outpoint -> utxo dict for outputs paying to us.
    # We use a plain dict keyed by (txid, out_idx). Python's built-in dict
    # uses hash randomization (PYTHONHASHSEED) so adversarial key construction
    # is not possible.
    owned: dict[tuple[str, int], dict] = {}

    for block in chain:
        tx = parse_transaction(block)
        txid = compute_txid(tx)

        # Record outputs belonging to us.
        for i, output in enumerate(tx["outputs"]):
            if output["recipient"] == my_pk:
                owned[(txid, i)] = {
                    "txid": txid,
                    "out_idx": i,
                    "value": output["value"],
                    "recipient": output["recipient"],
                }

        # Remove any of our outputs that this transaction spends.
        for inp in tx["inputs"]:
            key = (inp["prev_txid"], inp["prev_out_idx"])
            owned.pop(key, None)

    return list(owned.values())


def wallet_classify_coins_by_taint(
    chain: list[dict],
    owned_utxos: list[dict],
    blocklist: set[str],
) -> dict:
    # Build txid -> transaction lookup for O(1) ancestor resolution.
    tx_map: dict[str, dict] = {}
    for block in chain:
        tx = parse_transaction(block)
        tx_map[compute_txid(tx)] = tx

    def _is_tainted(txid: str, out_idx: int, visited: set) -> bool:
        """
        Return True if the output (txid, out_idx) is tainted.

        We pass 'visited' to avoid revisiting the same outpoint in case
        the same ancestor coin is reachable through multiple paths.
        """
        key = (txid, out_idx)
        if key in visited:
            return False
        visited.add(key)

        if txid not in tx_map:
            # Unknown txid — conservatively treat as untainted.
            return False

        tx = tx_map[txid]
        output = tx["outputs"][out_idx]

        # Direct check: was this output itself paid to a blocklisted address?
        if output["recipient"] in blocklist:
            return True

        # Recursive check: are any of the outputs that funded this transaction
        # (i.e., the outputs referenced by this transaction's inputs) tainted?
        for inp in tx["inputs"]:
            if _is_tainted(inp["prev_txid"], inp["prev_out_idx"], visited):
                return True

        return False

    tainted: list[dict] = []
    untainted: list[dict] = []

    for utxo in owned_utxos:
        if _is_tainted(utxo["txid"], utxo["out_idx"], set()):
            tainted.append(utxo)
        else:
            untainted.append(utxo)

    return {"tainted": tainted, "untainted": untainted}
