"""
solutions/wallet.py — Reference implementation of wallet.py.

FOR INSTRUCTOR USE ONLY. Do not distribute to students.
"""

from __future__ import annotations

import json
import os

from crypto_utils import keygen, sign, verify, kdf, aes_encrypt, aes_decrypt
from chain_utils import parse_transaction, compute_txid, compute_signing_bytes, compute_block_hash


def _as_block_dict(block: dict) -> dict:
    """Accept either a block dict or a Block-like object with to_dict()."""
    if hasattr(block, "to_dict"):
        block = block.to_dict()
    if not isinstance(block, dict):
        raise ValueError("Block must be a dict or Block-compatible object.")
    return block


def _as_chain_list(chain) -> list[dict]:
    """
    Accept either a list of block dicts/Block objects or a Blockchain-like object
    exposing to_list().
    """
    if hasattr(chain, "to_list"):
        chain = chain.to_list()
    elif not isinstance(chain, list):
        try:
            chain = list(chain)
        except TypeError as exc:
            raise ValueError("Chain must be a list or Blockchain-compatible object.") from exc

    return [_as_block_dict(block) for block in chain]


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
        # Each value is a UTXO dict with keys:
        #   txid, out_idx, value, recipient,
        #   taint ("unknown" | "tainted" | "untainted"),
        #   culprit (blocklisted address str, or None)
        self._utxos: dict[tuple[str, int], dict] = {}
        # The blocklist as of the last classify_coins_by_taint call.
        self._blocklist: set[str] = set()

    @classmethod
    def create(cls, passphrase: str) -> "Wallet":
        sk_hex, pk_hex = keygen()
        return cls(sk_hex, pk_hex)

    # -----------------------------------------------------------------------
    # Public accessors (method-only API surface)
    # -----------------------------------------------------------------------

    def get_secret_key(self) -> str:
        return self.secret_key

    def get_public_key(self) -> str:
        return self.public_key

    def get_head(self) -> str | None:
        return self.head

    @classmethod
    def load(cls, wallet_file: dict, passphrase: str) -> "Wallet":
        try:
            if wallet_file.get("version") != 1:
                raise ValueError("Unsupported wallet version")
            if wallet_file.get("kdf") != "scrypt":
                raise ValueError("Unsupported KDF")
            kdf_params = wallet_file.get("kdf_params", {})
            if (
                kdf_params.get("n") != 16384
                or kdf_params.get("r") != 8
                or kdf_params.get("p") != 1
            ):
                raise ValueError("Unsupported KDF parameters")

            salt_hex = wallet_file["salt"]
            nonce_hex = wallet_file["nonce"]
            ciphertext_hex = wallet_file["ciphertext"]
            key = kdf(passphrase, salt_hex)
            plaintext = aes_decrypt(key, nonce_hex, ciphertext_hex)
            state = json.loads(plaintext.decode("utf-8"))
            secret_key = state["secret_key"]
            public_key = state["public_key"]
            head = state.get("head")
            return cls(secret_key, public_key, head)
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError("Malformed wallet file") from exc

    def save(self, passphrase: str) -> dict:
        salt_hex = os.urandom(16).hex()
        key = kdf(passphrase, salt_hex)
        plaintext = json.dumps(
            {
                "secret_key": self.secret_key,
                "public_key": self.public_key,
                "head": self.head,
            },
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

    def scan_for_coins(self, chain: list[dict]) -> list[dict]:
        chain = _as_chain_list(chain)
        if self.head is None:
            # Fresh wallet: scan from genesis.
            start_idx = 0
        else:
            # Locate the saved head by searching backward from the tip.
            # In the common case (chain extended by a small diff), the head
            # sits just before the new blocks, so the search terminates after
            # checking only the diff — O(diff_size) instead of O(chain_length).
            start_idx = None
            for i in range(len(chain) - 1, -1, -1):
                if compute_block_hash(chain[i]) == self.head:
                    start_idx = i + 1
                    break
            if start_idx is None:
                raise ValueError(
                    "Wallet's saved head block was not found in the provided chain. "
                    "Refusing to scan an incompatible or tampered chain."
                )

        # Process only the new (unseen) blocks.
        for block in chain[start_idx:]:
            tx = parse_transaction(block)
            txid = compute_txid(tx)

            # Record outputs belonging to us (taint is unknown until classified).
            for i, output in enumerate(tx["outputs"]):
                if output["recipient"] == self.public_key:
                    self._utxos[(txid, i)] = {
                        "txid": txid,
                        "out_idx": i,
                        "value": output["value"],
                        "recipient": output["recipient"],
                        "taint": "unknown",
                        "culprit": None,
                    }

            # Remove any of our outputs that this transaction spends.
            for inp in tx["inputs"]:
                key = (inp["prev_txid"], inp["prev_out_idx"])
                self._utxos.pop(key, None)

        # Advance the saved head to the new tip.
        if chain:
            self.head = compute_block_hash(chain[-1])

        return list(self._utxos.values())

    def classify_coins_by_taint(
        self,
        chain: list[dict],
        blocklist: set[str],
    ) -> dict:
        chain = _as_chain_list(chain)
        blocklist = set(blocklist)
        # -----------------------------------------------------------------------
        # Step 1 — diff the submitted blocklist against the stored one.
        # -----------------------------------------------------------------------
        removed = self._blocklist - blocklist   # addresses no longer blocked
        added   = blocklist - self._blocklist   # addresses newly blocked

        # Rule 1: coins whose stored culprit was just un-blocked may no longer
        # be tainted — demote them to unknown for re-investigation.
        if removed:
            for utxo_data in self._utxos.values():
                if utxo_data["taint"] == "tainted" and utxo_data["culprit"] in removed:
                    utxo_data["taint"] = "unknown"
                    utxo_data["culprit"] = None

        # Rule 2: new blocked addresses may taint previously clean coins —
        # demote all untainted coins to unknown for re-investigation.
        if added:
            for utxo_data in self._utxos.values():
                if utxo_data["taint"] == "untainted":
                    utxo_data["taint"] = "unknown"
                    # culprit is already None for untainted coins

        # -----------------------------------------------------------------------
        # Step 2 — update the stored blocklist.
        # -----------------------------------------------------------------------
        self._blocklist = set(blocklist)

        # -----------------------------------------------------------------------
        # Step 3 — investigate only coins whose taint status is unknown.
        # -----------------------------------------------------------------------
        unknown_utxos = [u for u in self._utxos.values() if u["taint"] == "unknown"]

        if unknown_utxos:
            # Build txid -> transaction lookup once (amortised over all unknowns).
            tx_map: dict[str, dict] = {}
            for block in chain:
                tx = parse_transaction(block)
                tx_map[compute_txid(tx)] = tx

            def _find_culprit(txid: str, out_idx: int, visited: set) -> str | None:
                """
                Return the blocklisted address responsible for tainting
                output (txid, out_idx), or None if the output is untainted.
                """
                key = (txid, out_idx)
                if key in visited:
                    return None
                visited.add(key)

                if txid not in tx_map:
                    return None

                tx = tx_map[txid]
                output = tx["outputs"][out_idx]

                # Direct check: was this output paid to a blocklisted address?
                if output["recipient"] in blocklist:
                    return output["recipient"]

                # Recursive check: does any funding output carry taint?
                for inp in tx["inputs"]:
                    culprit = _find_culprit(inp["prev_txid"], inp["prev_out_idx"], visited)
                    if culprit is not None:
                        return culprit

                return None

            for utxo_data in unknown_utxos:
                culprit = _find_culprit(utxo_data["txid"], utxo_data["out_idx"], set())
                if culprit is not None:
                    utxo_data["taint"] = "tainted"
                    utxo_data["culprit"] = culprit
                else:
                    utxo_data["taint"] = "untainted"
                    utxo_data["culprit"] = None

        # -----------------------------------------------------------------------
        # Step 4 — build result from state (no re-computation needed).
        # -----------------------------------------------------------------------
        tainted:   list[dict] = []
        untainted: list[dict] = []

        for utxo_data in self._utxos.values():
            if utxo_data["taint"] == "tainted":
                tainted.append(utxo_data)
            else:
                untainted.append(utxo_data)

        return {"tainted": tainted, "untainted": untainted}
