"""
solutions/wallet.py — Reference implementation of wallet.py.

FOR INSTRUCTOR USE ONLY. Do not distribute to students.
"""

from __future__ import annotations

import json
import os

from crypto_utils import keygen, sign, verify, kdf, aes_encrypt, aes_decrypt
from chain_utils import parse_transaction, compute_txid, compute_block_hash
from models import (
    Blockchain, SecretKey, PublicKey, BlockHash,
    TransactionContents, TxInput, TxOutput, Value, OutIndex, TxID,
)
from transaction import Transaction


class Wallet:
    """
    An in-memory wallet that manages a secp256k1 keypair and interacts
    with the blockchain.

    Attributes:
        secret_key (SecretKey): Hex-encoded 32-byte private key (64 characters).
        public_key (PublicKey): Hex-encoded 33-byte compressed public key (66 characters).

    Internal state (not exposed to students):
        _seen_tip (BlockHash | None): hash of the last block this wallet processed,
            or None if the wallet has never scanned a chain.
        _utxos (dict): the wallet's current UTXO set, keyed by (txid, out_idx).
        _blocklist (set): the blocklist as of the last classify_coins_by_taint call.
    """

    def __init__(
        self,
        secret_key: SecretKey,
        public_key: PublicKey,
    ) -> None:
        self.secret_key = secret_key
        self.public_key = public_key
        # Internal state — students choose their own representation.
        self._seen_tip: BlockHash | None = None
        # Each value is a UTXO dict with keys:
        #   txid, out_idx, value, recipient,
        #   taint ("unknown" | "tainted" | "untainted"),
        #   culprit (blocklisted PublicKey, or None)
        self._utxos: dict[tuple[str, int], dict] = {}
        # The blocklist as of the last classify_coins_by_taint call.
        self._blocklist: set[PublicKey] = set()

    @classmethod
    def create(cls) -> "Wallet":
        sk_hex, pk_hex = keygen()
        return cls(SecretKey(sk_hex), PublicKey(pk_hex))

    # -----------------------------------------------------------------------
    # Public accessors
    # -----------------------------------------------------------------------

    def get_secret_key(self) -> SecretKey:
        return self.secret_key

    def get_public_key(self) -> PublicKey:
        return self.public_key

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
            secret_key = SecretKey(state["secret_key"])
            public_key = PublicKey(state["public_key"])
            return cls(secret_key, public_key)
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

    def scan_for_coins(self, chain: Blockchain) -> list[dict]:
        if self._seen_tip is None:
            # Fresh wallet: scan from genesis.
            start_idx = 0
        else:
            # Locate the previously seen tip by searching backward from the
            # current tip. In the common case (chain extended by a small diff),
            # the saved tip sits just before the new blocks, so the search
            # terminates after checking only the diff — O(diff_size) instead
            # of O(chain_length).
            start_idx = None
            for i in range(len(chain) - 1, -1, -1):
                if compute_block_hash(chain[i]) == self._seen_tip:
                    start_idx = i + 1
                    break
            if start_idx is None:
                raise ValueError(
                    "The provided chain is not an extension of the chain this "
                    "wallet previously processed. Refusing to scan."
                )

        # Process only the new (unseen) blocks.
        for block in chain[start_idx:]:
            tx = parse_transaction(block)
            txid = compute_txid(tx)

            # Record outputs belonging to us (taint is unknown until classified).
            for i, output in enumerate(tx.outputs):
                if output.recipient == self.public_key:
                    self._utxos[(txid, i)] = {
                        "txid": txid,
                        "out_idx": i,
                        "value": output.value,
                        "recipient": output.recipient,
                        "taint": "unknown",
                        "culprit": None,
                    }

            # Remove any of our outputs that this transaction spends.
            for inp in tx.inputs:
                key = (inp.prev_txid, inp.prev_out_idx)
                self._utxos.pop(key, None)

        # Advance the saved tip to the new chain tip.
        if chain:
            self._seen_tip = compute_block_hash(chain[-1])

        return list(self._utxos.values())

    def classify_coins_by_taint(
        self,
        chain: Blockchain,
        blocklist: set[PublicKey],
    ) -> dict:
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

        # -----------------------------------------------------------------------
        # Step 2 — update the stored blocklist.
        # -----------------------------------------------------------------------
        self._blocklist = set(blocklist)

        # -----------------------------------------------------------------------
        # Step 3 — investigate only coins whose taint status is unknown.
        # -----------------------------------------------------------------------
        unknown_utxos = [u for u in self._utxos.values() if u["taint"] == "unknown"]

        if unknown_utxos:
            # Build txid -> TransactionContents lookup once (amortised over all unknowns).
            tx_map: dict[str, object] = {}
            for block in chain:
                tx = parse_transaction(block)
                tx_map[compute_txid(tx)] = tx

            def _find_culprit(txid: str, out_idx: int, visited: set) -> PublicKey | None:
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
                output = tx.outputs[out_idx]

                # Direct check: was this output paid to a blocklisted address?
                if output.recipient in blocklist:
                    return output.recipient

                # Recursive check: does any funding output carry taint?
                for inp in tx.inputs:
                    culprit = _find_culprit(inp.prev_txid, inp.prev_out_idx, visited)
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

    def create_transaction(
        self,
        recipients: list[PublicKey],
        values: list[int],
    ) -> Transaction:
        """
        Construct and authorize a transaction paying each recipient the
        corresponding value, funded from this wallet's available UTXOs.

        Raises ValueError if the wallet's available balance is insufficient.
        """
        total_out = sum(values)

        # Greedily select UTXOs until we have enough to cover the payment.
        selected: list[dict] = []
        total_in = 0
        for utxo in self._utxos.values():
            if total_in >= total_out:
                break
            selected.append(utxo)
            total_in += utxo["value"]

        if total_in < total_out:
            raise ValueError(
                f"Insufficient funds: wallet balance is {total_in}, "
                f"but {total_out} is required."
            )

        # Build transaction inputs from the selected UTXOs.
        inputs = [
            TxInput(
                prev_txid=TxID(u["txid"]),
                prev_out_idx=OutIndex(u["out_idx"]),
            )
            for u in selected
        ]

        # Build the requested outputs.
        outputs = [
            TxOutput(value=Value(v), recipient=PublicKey(r))
            for r, v in zip(recipients, values)
        ]

        # Add a change output back to this wallet if inputs exceed the payment.
        change = total_in - total_out
        if change > 0:
            outputs.append(TxOutput(value=Value(change), recipient=self.public_key))

        tx = TransactionContents(inputs=inputs, outputs=outputs)

        # All selected UTXOs are owned by this wallet's single keypair.
        secret_keys = [self.secret_key] * len(inputs)
        return Transaction.authorize_tx(tx, secret_keys)
