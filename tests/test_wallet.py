"""
tests/test_wallet.py — Unit and integration tests for wallet.py.

Tests are written against the student-facing API (wallet.py).
For grading, swap the import to solutions.wallet.
"""

import json
import pytest

from crypto_utils import keygen
from chain_utils import compute_txid

# ---------------------------------------------------------------------------
# Toggle between student submission and reference solution:
# ---------------------------------------------------------------------------
# from wallet import (
#     wallet_create,
#     wallet_open,
#     wallet_save,
#     wallet_scan_for_coins,
#     wallet_classify_coins_by_taint,
# )

from solutions.wallet import (
    wallet_create,
    wallet_open,
    wallet_save,
    wallet_scan_for_coins,
    wallet_classify_coins_by_taint,
)


# ===========================================================================
# wallet_create
# ===========================================================================

class TestWalletCreate:
    def test_returns_dict(self):
        wf = wallet_create("hunter2")
        assert isinstance(wf, dict)

    def test_required_fields_present(self):
        wf = wallet_create("pass")
        for field in ("version", "kdf", "kdf_params", "salt", "nonce", "ciphertext"):
            assert field in wf, f"Missing field: {field}"

    def test_version_is_1(self):
        assert wallet_create("x")["version"] == 1

    def test_kdf_is_scrypt(self):
        assert wallet_create("x")["kdf"] == "scrypt"

    def test_kdf_params_correct(self):
        params = wallet_create("x")["kdf_params"]
        assert params == {"n": 16384, "r": 8, "p": 1}

    def test_salt_is_hex_string(self):
        salt = wallet_create("x")["salt"]
        assert isinstance(salt, str)
        bytes.fromhex(salt)  # raises if not valid hex

    def test_salt_is_16_bytes(self):
        salt = wallet_create("x")["salt"]
        assert len(bytes.fromhex(salt)) == 16

    def test_nonce_is_12_bytes(self):
        nonce = wallet_create("x")["nonce"]
        assert len(bytes.fromhex(nonce)) == 12

    def test_two_wallets_have_different_salts(self):
        wf1 = wallet_create("same_pass")
        wf2 = wallet_create("same_pass")
        assert wf1["salt"] != wf2["salt"]

    def test_two_wallets_have_different_keys(self):
        ws1 = wallet_open(wallet_create("p"), "p")
        ws2 = wallet_open(wallet_create("p"), "p")
        assert ws1["public_key"] != ws2["public_key"]


# ===========================================================================
# wallet_open
# ===========================================================================

class TestWalletOpen:
    def test_open_correct_passphrase(self):
        wf = wallet_create("correct")
        ws = wallet_open(wf, "correct")
        assert isinstance(ws, dict)
        assert "secret_key" in ws
        assert "public_key" in ws

    def test_secret_key_hex_format(self):
        ws = wallet_open(wallet_create("p"), "p")
        sk_bytes = bytes.fromhex(ws["secret_key"])
        assert len(sk_bytes) == 32

    def test_public_key_hex_format(self):
        ws = wallet_open(wallet_create("p"), "p")
        pk_bytes = bytes.fromhex(ws["public_key"])
        assert len(pk_bytes) == 33

    def test_public_key_compressed_prefix(self):
        """Compressed secp256k1 public keys start with 02 or 03."""
        ws = wallet_open(wallet_create("p"), "p")
        prefix = ws["public_key"][:2]
        assert prefix in ("02", "03")

    def test_wrong_passphrase_raises(self):
        wf = wallet_create("correct")
        with pytest.raises((ValueError, Exception)):
            wallet_open(wf, "wrong")

    def test_round_trip_preserves_keys(self):
        wf = wallet_create("roundtrip")
        ws1 = wallet_open(wf, "roundtrip")
        ws2 = wallet_open(wf, "roundtrip")
        assert ws1["secret_key"] == ws2["secret_key"]
        assert ws1["public_key"] == ws2["public_key"]

    def test_empty_passphrase_works(self):
        wf = wallet_create("")
        ws = wallet_open(wf, "")
        assert "public_key" in ws

    def test_unicode_passphrase_works(self):
        wf = wallet_create("🔑passphrase")
        ws = wallet_open(wf, "🔑passphrase")
        assert "public_key" in ws


# ===========================================================================
# wallet_save
# ===========================================================================

class TestWalletSave:
    def test_save_then_open(self):
        original_ws = wallet_open(wallet_create("p"), "p")
        saved_wf = wallet_save(original_ws, "newpass")
        recovered_ws = wallet_open(saved_wf, "newpass")
        assert recovered_ws["secret_key"] == original_ws["secret_key"]
        assert recovered_ws["public_key"] == original_ws["public_key"]

    def test_save_produces_fresh_salt(self):
        ws = wallet_open(wallet_create("p"), "p")
        wf1 = wallet_save(ws, "p")
        wf2 = wallet_save(ws, "p")
        assert wf1["salt"] != wf2["salt"]

    def test_save_wrong_passphrase_cant_open(self):
        ws = wallet_open(wallet_create("p"), "p")
        saved_wf = wallet_save(ws, "newpass")
        with pytest.raises((ValueError, Exception)):
            wallet_open(saved_wf, "oldpass")


# ===========================================================================
# wallet_scan_for_coins
# ===========================================================================

class TestWalletScanForCoins:
    def test_returns_list(self, simple_chain, keys):
        _, alice_pk = keys["alice"]
        ws = {"secret_key": keys["alice"][0], "public_key": alice_pk}
        result = wallet_scan_for_coins(simple_chain, ws)
        assert isinstance(result, list)

    def test_scan_finds_no_coins_for_wrong_key(self, simple_chain):
        # A fresh key that has never received anything.
        sk, pk = keygen()
        ws = {"secret_key": sk, "public_key": pk}
        result = wallet_scan_for_coins(simple_chain, ws)
        assert result == []

    def test_genesis_coins_found_before_spent(self, genesis_block, keys):
        """Before any spending, Alice should see her genesis coin."""
        _, alice_pk = keys["alice"]
        ws = {"secret_key": keys["alice"][0], "public_key": alice_pk}
        chain = [genesis_block]
        result = wallet_scan_for_coins(chain, ws)
        assert len(result) == 1
        assert result[0]["value"] == 100
        assert result[0]["recipient"] == alice_pk

    def test_spent_coin_not_returned(self, simple_chain, keys):
        """
        In simple_chain, Alice's genesis 100 was spent in block 1.
        Her block-1 change (60) was spent in block 4.
        Alice should have 0 UTXOs after the full chain.
        """
        _, alice_pk = keys["alice"]
        ws = {"secret_key": keys["alice"][0], "public_key": alice_pk}
        result = wallet_scan_for_coins(simple_chain, ws)
        assert result == []

    def test_bob_has_correct_utxos(self, simple_chain, keys):
        """
        Bob's UTXOs after simple_chain:
          - tx2 out1: 20  (Bob's change from spending genesis 50)
        The 40 Bob received in block 1 was spent in block 3.
        """
        _, bob_pk = keys["bob"]
        ws = {"secret_key": keys["bob"][0], "public_key": bob_pk}
        result = wallet_scan_for_coins(simple_chain, ws)
        assert len(result) == 1
        assert result[0]["value"] == 20

    def test_carol_has_two_utxos(self, simple_chain, keys):
        """Carol receives coins in block 2 (30) and block 4 (60)."""
        _, carol_pk = keys["carol"]
        ws = {"secret_key": keys["carol"][0], "public_key": carol_pk}
        result = wallet_scan_for_coins(simple_chain, ws)
        values = sorted(r["value"] for r in result)
        assert values == [30, 60]

    def test_utxo_dict_has_required_fields(self, genesis_block, keys):
        _, alice_pk = keys["alice"]
        ws = {"secret_key": keys["alice"][0], "public_key": alice_pk}
        result = wallet_scan_for_coins([genesis_block], ws)
        assert len(result) == 1
        utxo = result[0]
        for field in ("txid", "out_idx", "value", "recipient"):
            assert field in utxo, f"Missing field: {field}"

    def test_utxo_txid_correct(self, genesis_block, keys):
        _, alice_pk = keys["alice"]
        ws = {"secret_key": keys["alice"][0], "public_key": alice_pk}
        result = wallet_scan_for_coins([genesis_block], ws)
        expected_txid = compute_txid(genesis_block["transaction"])
        assert result[0]["txid"] == expected_txid

    def test_utxo_out_idx_correct(self, genesis_block, keys):
        """Alice's genesis coin is at index 0."""
        _, alice_pk = keys["alice"]
        ws = {"secret_key": keys["alice"][0], "public_key": alice_pk}
        result = wallet_scan_for_coins([genesis_block], ws)
        assert result[0]["out_idx"] == 0

        _, bob_pk = keys["bob"]
        ws_bob = {"secret_key": keys["bob"][0], "public_key": bob_pk}
        result_bob = wallet_scan_for_coins([genesis_block], ws_bob)
        assert result_bob[0]["out_idx"] == 1


# ===========================================================================
# wallet_classify_coins_by_taint
# ===========================================================================

class TestWalletClassifyByTaint:
    def test_returns_tainted_and_untainted_keys(self, aml_chain, keys, blocklist_set):
        _, bob_pk = keys["bob"]
        ws = {"secret_key": keys["bob"][0], "public_key": bob_pk}
        owned = wallet_scan_for_coins(aml_chain, ws)
        result = wallet_classify_coins_by_taint(aml_chain, owned, blocklist_set)
        assert "tainted" in result
        assert "untainted" in result

    def test_untainted_coins_from_clean_genesis(self, simple_chain, keys):
        """
        In simple_chain there is no blocklist source, so no coins are tainted
        regardless of the blocklist.
        """
        _, bob_pk = keys["bob"]
        ws = {"secret_key": keys["bob"][0], "public_key": bob_pk}
        blocklist = set()  # empty
        owned = wallet_scan_for_coins(simple_chain, ws)
        result = wallet_classify_coins_by_taint(simple_chain, owned, blocklist)
        assert result["tainted"] == []
        assert len(result["untainted"]) == len(owned)

    def test_all_clean_with_empty_blocklist(self, aml_chain, keys):
        _, bob_pk = keys["bob"]
        ws = {"secret_key": keys["bob"][0], "public_key": bob_pk}
        owned = wallet_scan_for_coins(aml_chain, ws)
        result = wallet_classify_coins_by_taint(aml_chain, owned, set())
        assert result["tainted"] == []

    def test_bob_has_one_tainted_one_untainted(self, aml_chain, keys, blocklist_set):
        """
        In aml_chain:
          - Bob receives 40 from Alice (clean) → untainted
          - Bob receives 25 from Dave who had tainted coins → tainted
        """
        _, bob_pk = keys["bob"]
        ws = {"secret_key": keys["bob"][0], "public_key": bob_pk}
        owned = wallet_scan_for_coins(aml_chain, ws)
        result = wallet_classify_coins_by_taint(aml_chain, owned, blocklist_set)
        assert len(result["tainted"]) == 1
        assert len(result["untainted"]) == 1
        assert result["tainted"][0]["value"] == 25
        assert result["untainted"][0]["value"] == 40

    def test_carol_coin_is_tainted(self, aml_chain, keys, blocklist_set):
        """
        Carol received 50 from Eve (blocklisted in genesis); she then split it
        and kept 25 change. That 25 is tainted.
        """
        _, carol_pk = keys["carol"]
        ws = {"secret_key": keys["carol"][0], "public_key": carol_pk}
        owned = wallet_scan_for_coins(aml_chain, ws)
        result = wallet_classify_coins_by_taint(aml_chain, owned, blocklist_set)
        assert len(result["tainted"]) == 1
        assert result["tainted"][0]["value"] == 25
        assert result["untainted"] == []

    def test_dave_coin_is_untainted(self, aml_chain, keys, blocklist_set):
        """
        Dave receives 60 directly from Alice (clean coins). He also had 25
        tainted coins (already spent). His only UTXO is the 60, which is clean.
        """
        _, dave_pk = keys["dave"]
        ws = {"secret_key": keys["dave"][0], "public_key": dave_pk}
        owned = wallet_scan_for_coins(aml_chain, ws)
        result = wallet_classify_coins_by_taint(aml_chain, owned, blocklist_set)
        assert len(result["untainted"]) == 1
        assert result["untainted"][0]["value"] == 60
        assert result["tainted"] == []

    def test_empty_owned_utxos(self, aml_chain, blocklist_set):
        result = wallet_classify_coins_by_taint(aml_chain, [], blocklist_set)
        assert result["tainted"] == []
        assert result["untainted"] == []

    def test_all_utxos_classified(self, aml_chain, keys, blocklist_set):
        """Every owned UTXO must appear in exactly one of the two lists."""
        _, bob_pk = keys["bob"]
        ws = {"secret_key": keys["bob"][0], "public_key": bob_pk}
        owned = wallet_scan_for_coins(aml_chain, ws)
        result = wallet_classify_coins_by_taint(aml_chain, owned, blocklist_set)
        all_classified = result["tainted"] + result["untainted"]
        assert len(all_classified) == len(owned)

    def test_direct_blocklisted_recipient_is_tainted(self, aml_chain, keys, blocklist_set):
        """
        Any coin whose direct recipient is on the blocklist should be tainted.
        We verify via the genesis AML block: Eve's genesis output would be tainted
        if she hadn't spent it (but we can check the logic through Carol's trace).
        """
        # Indirect test: Carol's coins trace back to Eve's genesis output.
        _, carol_pk = keys["carol"]
        ws = {"secret_key": keys["carol"][0], "public_key": carol_pk}
        owned = wallet_scan_for_coins(aml_chain, ws)
        result = wallet_classify_coins_by_taint(aml_chain, owned, blocklist_set)
        # All Carol's coins should be tainted.
        assert all(u in result["tainted"] for u in owned)
