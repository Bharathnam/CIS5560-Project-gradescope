"""
solutions/wallet.py — Reference implementation of wallet.py.

FOR INSTRUCTOR USE ONLY. Do not distribute to students.
"""

from __future__ import annotations

import json

from crypto_utils import SymEncScheme, SymCiphertext
from chain_utils import parse_transaction, compute_txid, compute_block_hash
from models import (
    Blockchain, BlockHash,
    TxInput, TxOutput, Value, OutIndex, TxID,
)
from address import address, authkey, generate_addr_and_key
from transaction import Transaction


class Wallet:
    """
    An in-memory wallet that manages a keypair and interacts with the blockchain.

    Attributes:
        auth_key (authkey): The secret key used to authorize transactions.
        addr     (address): The address identifying this wallet on-chain.

    Internal state (not exposed to students):
        _seen_tip (tuple[int, BlockHash] | None): (index, hash) of the last
            processed block, or None if the wallet has never scanned a chain.
            Storing the index enables O(1) extension/non-extension detection.
        _utxos (dict): the wallet's current UTXO set, keyed by (txid, out_idx).
        _blocklist (set): the blocklist as of the last classify_coins_by_taint call.
    """

    def __init__(
        self,
        auth_key: authkey,
        addr: address,
    ) -> None:
        self.auth_key = auth_key
        self.addr = addr
        self._seen_tip: tuple[int, BlockHash] | None = None
        self._utxos: dict[tuple[str, int], dict] = {}
        self._blocklist: set[address] = set()

    @classmethod
    def create(cls) -> "Wallet":
        addr, key = generate_addr_and_key()
        return cls(key, addr)

    # -----------------------------------------------------------------------
    # Public accessors
    # -----------------------------------------------------------------------

    def get_authkey(self) -> authkey:
        return self.auth_key

    def get_address(self) -> address:
        return self.addr

    @classmethod
    def load(cls, wallet_file: dict, passphrase: str) -> "Wallet":
        try:
            version = wallet_file.get("version")
            if version == 1:
                if wallet_file.get("kdf") != "scrypt":
                    raise ValueError("Unsupported KDF")
                kdf_params = wallet_file.get("kdf_params", {})
                if (
                    kdf_params.get("n") != 16384
                    or kdf_params.get("r") != 8
                    or kdf_params.get("p") != 1
                ):
                    raise ValueError("Unsupported KDF parameters")
                key = SymEncScheme.keygen(passphrase, salt_hex=wallet_file["salt"])
                ct = SymCiphertext(wallet_file["nonce"] + wallet_file["ciphertext"])
                plaintext = SymEncScheme.dec(key, ct)
            else:
                raise ValueError(f"Unsupported wallet version: {version}")

            state = json.loads(plaintext.decode("utf-8"))
            auth_key = authkey(state["auth_key"])
            addr = address(state["addr"])
            return cls(auth_key, addr)
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError("Malformed wallet file") from exc

    def save(self, passphrase: str) -> dict:
        key = SymEncScheme.keygen(passphrase)          # generates fresh random salt
        plaintext = json.dumps(
            {
                "auth_key": self.auth_key,
                "addr": self.addr,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        ct = SymEncScheme.enc(key, plaintext)
        return {
            "version": 1,
            "kdf": "scrypt",
            "kdf_params": {"n": 16384, "r": 8, "p": 1},
            "salt": key.salt_hex,
            "nonce": ct.nonce_hex,
            "ciphertext": ct.ciphertext_hex,
        }

    def scan_for_coins(self, chain: Blockchain) -> list[dict]:
        if len(chain) == 0:
            return list(self._utxos.values())

        if self._seen_tip is None:
            start_idx = 0
        else:
            saved_idx, saved_hash = self._seen_tip
            if saved_idx >= len(chain) or compute_block_hash(chain[saved_idx]) != saved_hash:
                raise ValueError(
                    "The provided chain is not an extension of the chain this "
                    "wallet previously processed. Refusing to scan."
                )
            start_idx = saved_idx + 1

        for block in chain[start_idx:]:
            tx = parse_transaction(block)
            txid = compute_txid(tx)

            for i, output in enumerate(tx.txoutputs):
                if output.recipient == self.addr:
                    self._utxos[(txid, i)] = {
                        "txid": txid,
                        "out_idx": i,
                        "value": output.value,
                        "recipient": output.recipient,
                        "taint": "unknown",
                        "culprit": None,
                    }

            for inp in tx.txinputs:
                key = (inp.prev_txid, inp.prev_out_idx)
                self._utxos.pop(key, None)

        last_idx = len(chain) - 1
        self._seen_tip = (last_idx, compute_block_hash(chain[last_idx]))

        return list(self._utxos.values())

    def classify_coins_by_taint(
        self,
        chain: Blockchain,
        blocklist: set[address],
    ) -> dict:
        blocklist = set(blocklist)
        removed = self._blocklist - blocklist
        added = blocklist - self._blocklist

        if removed:
            for utxo_data in self._utxos.values():
                if utxo_data["taint"] == "tainted" and utxo_data["culprit"] in removed:
                    utxo_data["taint"] = "unknown"
                    utxo_data["culprit"] = None

        if added:
            for utxo_data in self._utxos.values():
                if utxo_data["taint"] == "untainted":
                    utxo_data["taint"] = "unknown"

        self._blocklist = set(blocklist)

        unknown_utxos = [u for u in self._utxos.values() if u["taint"] == "unknown"]

        if unknown_utxos:
            tx_map: dict[str, object] = {}
            for block in chain:
                tx = parse_transaction(block)
                tx_map[compute_txid(tx)] = tx

            def _find_culprit(txid: str, out_idx: int, visited: set) -> address | None:
                key = (txid, out_idx)
                if key in visited:
                    return None
                visited.add(key)

                if txid not in tx_map:
                    return None

                tx = tx_map[txid]
                output = tx.txoutputs[out_idx]

                if output.recipient in blocklist:
                    return output.recipient

                for inp in tx.txinputs:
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

        tainted: list[dict] = []
        untainted: list[dict] = []

        for utxo_data in self._utxos.values():
            if utxo_data["taint"] == "tainted":
                tainted.append(utxo_data)
            else:
                untainted.append(utxo_data)

        return {"tainted": tainted, "untainted": untainted}

    def create_transaction(
        self,
        recipients: list[address],
        values: list[int],
    ) -> Transaction:
        total_out = sum(values)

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

        txinputs = [
            TxInput(
                prev_txid=TxID(u["txid"]),
                prev_out_idx=OutIndex(u["out_idx"]),
            )
            for u in selected
        ]

        txoutputs = [
            TxOutput(value=Value(v), recipient=address(r))
            for r, v in zip(recipients, values)
        ]

        change = total_in - total_out
        if change > 0:
            txoutputs.append(TxOutput(value=Value(change), recipient=self.addr))

        auth_keys = [authkey(self.auth_key)] * len(txinputs)
        tx = Transaction(txinputs=txinputs, txoutputs=txoutputs)
        tx.authorize_tx(auth_keys)
        return tx
