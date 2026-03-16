"""
tests/test_miner.py — Unit and integration tests for miner.py.

Tests are written against the student-facing API (miner.py).
For grading, swap the import to solutions.miner to verify the reference solution,
or keep it as-is to run against student submissions.
"""

import copy
import pytest

from crypto_utils import keygen, sign
from chain_utils import compute_txid, compute_block_hash, compute_signing_bytes

# ---------------------------------------------------------------------------
# Toggle between student submission and reference solution:
# ---------------------------------------------------------------------------
# from miner import (
#     utxo_initialize,
#     utxo_apply_transaction,
#     transaction_validate,
#     chain_append_block,
# )

from solutions.miner import (
    utxo_initialize,
    utxo_apply_transaction,
    transaction_validate,
    chain_append_block,
)

from tests.conftest import _make_signed_tx


# ===========================================================================
# utxo_initialize
# ===========================================================================

class TestUtxoInitialize:
    def test_returns_dict(self, genesis_block):
        utxo_set = utxo_initialize(genesis_block)
        assert isinstance(utxo_set, dict)

    def test_correct_number_of_utxos(self, genesis_block):
        utxo_set = utxo_initialize(genesis_block)
        assert len(utxo_set) == 2

    def test_utxo_keys_are_outpoint_tuples(self, genesis_block):
        utxo_set = utxo_initialize(genesis_block)
        txid = compute_txid(genesis_block["transaction"])
        assert (txid, 0) in utxo_set
        assert (txid, 1) in utxo_set

    def test_utxo_values_correct(self, genesis_block, keys):
        utxo_set = utxo_initialize(genesis_block)
        txid = compute_txid(genesis_block["transaction"])
        assert utxo_set[(txid, 0)]["value"] == 100
        assert utxo_set[(txid, 0)]["recipient"] == keys["alice"][1]
        assert utxo_set[(txid, 1)]["value"] == 50
        assert utxo_set[(txid, 1)]["recipient"] == keys["bob"][1]

    def test_genesis_with_single_output(self, keys):
        alice_pk = keys["alice"][1]
        block = {"prev_hash": None, "transaction": {
            "inputs": [],
            "outputs": [{"value": 999, "recipient": alice_pk}],
        }}
        utxo_set = utxo_initialize(block)
        assert len(utxo_set) == 1
        txid = compute_txid(block["transaction"])
        assert utxo_set[(txid, 0)]["value"] == 999


# ===========================================================================
# utxo_apply_transaction
# ===========================================================================

class TestUtxoApplyTransaction:
    def test_spent_utxo_removed(self, genesis_block, keys):
        alice_sk, alice_pk = keys["alice"]
        bob_pk = keys["bob"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        utxo_apply_transaction(utxo_set, tx)
        assert (g_txid, 0) not in utxo_set

    def test_new_utxos_added(self, genesis_block, keys):
        alice_sk, alice_pk = keys["alice"]
        bob_pk = keys["bob"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 60, "recipient": alice_pk}, {"value": 40, "recipient": bob_pk}],
        )
        utxo_apply_transaction(utxo_set, tx)
        new_txid = compute_txid(tx)
        assert (new_txid, 0) in utxo_set
        assert (new_txid, 1) in utxo_set

    def test_unrelated_utxo_preserved(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        utxo_apply_transaction(utxo_set, tx)
        # Bob's genesis output (index 1) should still be there.
        assert (g_txid, 1) in utxo_set

    def test_utxo_set_size_after_apply(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        carol_pk = keys["carol"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        # Spend 1 input, create 2 outputs → net change: +1
        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 70, "recipient": carol_pk}, {"value": 30, "recipient": carol_pk}],
        )
        utxo_apply_transaction(utxo_set, tx)
        assert len(utxo_set) == 3  # was 2, removed 1, added 2


# ===========================================================================
# transaction_validate
# ===========================================================================

class TestTransactionValidate:
    def test_valid_transaction_passes(self, genesis_block, keys):
        alice_sk, alice_pk = keys["alice"]
        bob_pk = keys["bob"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        # Should not raise.
        transaction_validate(tx, utxo_set, set())

    def test_duplicate_inputs_rejected(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        # Build tx with same input twice but matching output sum.
        # (We can't actually have valid sigs for the duplicate, but
        #  the duplicate check should fire before signature verification.)
        tx = {
            "inputs": [
                {"prev_txid": g_txid, "prev_out_idx": 0, "signature": "aa"},
                {"prev_txid": g_txid, "prev_out_idx": 0, "signature": "aa"},
            ],
            "outputs": [{"value": 200, "recipient": bob_pk}],
        }
        with pytest.raises(ValueError, match=r"(?i)duplic"):
            transaction_validate(tx, utxo_set, set())

    def test_nonexistent_utxo_rejected(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        utxo_set = utxo_initialize(genesis_block)

        fake_txid = "a" * 64
        tx = _make_signed_tx(
            [(fake_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        with pytest.raises(ValueError):
            transaction_validate(tx, utxo_set, set())

    def test_bad_signature_rejected(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        # Corrupt the signature.
        tx["inputs"][0]["signature"] = "deadbeef" * 16
        with pytest.raises(ValueError):
            transaction_validate(tx, utxo_set, set())

    def test_wrong_signer_rejected(self, genesis_block, keys):
        """Bob tries to spend Alice's coin."""
        bob_sk, bob_pk = keys["bob"]
        alice_pk       = keys["alice"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        # Alice's coin is at index 0; sign with Bob's key.
        tx = _make_signed_tx(
            [(g_txid, 0, bob_sk)],
            [{"value": 100, "recipient": alice_pk}],
        )
        with pytest.raises(ValueError):
            transaction_validate(tx, utxo_set, set())

    def test_money_creation_rejected(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        # Input value is 100 but we try to output 101.
        tx = {
            "inputs": [],
            "outputs": [],
        }
        # Build manually to bypass _make_signed_tx value conservation.
        tx = {
            "inputs": [
                {"prev_txid": g_txid, "prev_out_idx": 0, "signature": None}
            ],
            "outputs": [{"value": 101, "recipient": bob_pk}],
        }
        signing_bytes = compute_signing_bytes(tx)
        tx["inputs"][0]["signature"] = sign(alice_sk, signing_bytes)
        with pytest.raises(ValueError):
            transaction_validate(tx, utxo_set, set())

    def test_money_destruction_rejected(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = {
            "inputs": [{"prev_txid": g_txid, "prev_out_idx": 0, "signature": None}],
            "outputs": [{"value": 99, "recipient": bob_pk}],
        }
        signing_bytes = compute_signing_bytes(tx)
        tx["inputs"][0]["signature"] = sign(alice_sk, signing_bytes)
        with pytest.raises(ValueError):
            transaction_validate(tx, utxo_set, set())

    def test_aml_output_to_blocklisted_rejected(self, genesis_block, keys, blocklist_set):
        alice_sk = keys["alice"][0]
        eve_pk   = keys["eve"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        # Try to pay directly to blocklisted Eve.
        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": eve_pk}],
        )
        with pytest.raises(ValueError, match=r"(?i)aml|blocklist"):
            transaction_validate(tx, utxo_set, blocklist_set)

    def test_aml_change_to_blocklisted_rejected(self, genesis_block, keys, blocklist_set):
        """Change output going to a blocklisted address should also be rejected."""
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        eve_pk   = keys["eve"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 60, "recipient": bob_pk}, {"value": 40, "recipient": eve_pk}],
        )
        with pytest.raises(ValueError, match=r"(?i)aml|blocklist"):
            transaction_validate(tx, utxo_set, blocklist_set)

    def test_aml_not_triggered_without_blocklisted_output(
        self, genesis_block, keys, blocklist_set
    ):
        """A transaction that doesn't pay Eve should pass AML even if Eve is blocklisted."""
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        # Should not raise.
        transaction_validate(tx, utxo_set, blocklist_set)

    def test_multi_input_valid(self, genesis_block, keys):
        """A transaction with two inputs from different owners is valid if both sign."""
        alice_sk, alice_pk = keys["alice"]
        bob_sk,   bob_pk   = keys["bob"]
        carol_pk           = keys["carol"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        # Alice (100) + Bob (50) → Carol (150)
        tx = {
            "inputs": [
                {"prev_txid": g_txid, "prev_out_idx": 0, "signature": None},
                {"prev_txid": g_txid, "prev_out_idx": 1, "signature": None},
            ],
            "outputs": [{"value": 150, "recipient": carol_pk}],
        }
        signing_bytes = compute_signing_bytes(tx)
        tx["inputs"][0]["signature"] = sign(alice_sk, signing_bytes)
        tx["inputs"][1]["signature"] = sign(bob_sk, signing_bytes)
        # Should not raise.
        transaction_validate(tx, utxo_set, set())


# ===========================================================================
# chain_append_block
# ===========================================================================

class TestChainAppendBlock:
    def test_valid_block_appended(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])
        chain = [genesis_block]

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        chain, utxo_set = chain_append_block(chain, utxo_set, tx)
        assert len(chain) == 2
        assert chain[-1]["transaction"] is tx

    def test_prev_hash_correct(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])
        chain = [genesis_block]

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        chain, _ = chain_append_block(chain, utxo_set, tx)
        expected_prev_hash = compute_block_hash(genesis_block)
        assert chain[1]["prev_hash"] == expected_prev_hash

    def test_utxo_set_updated_after_append(self, genesis_block, keys):
        alice_sk, alice_pk = keys["alice"]
        bob_pk = keys["bob"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])
        chain = [genesis_block]

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 40, "recipient": bob_pk}, {"value": 60, "recipient": alice_pk}],
        )
        chain, utxo_set = chain_append_block(chain, utxo_set, tx)
        # Old outpoint gone.
        assert (g_txid, 0) not in utxo_set
        # New outpoints present.
        new_txid = compute_txid(tx)
        assert (new_txid, 0) in utxo_set
        assert (new_txid, 1) in utxo_set

    def test_invalid_transaction_raises(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        utxo_set = utxo_initialize(genesis_block)
        chain = [genesis_block]

        fake_txid = "b" * 64
        tx = _make_signed_tx(
            [(fake_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        with pytest.raises(ValueError):
            chain_append_block(chain, utxo_set, tx)

    def test_chain_unchanged_on_invalid(self, genesis_block, keys):
        """Chain must not be mutated when the transaction is invalid."""
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        utxo_set = utxo_initialize(genesis_block)
        chain = [genesis_block]
        original_len = len(chain)

        fake_txid = "c" * 64
        tx = _make_signed_tx(
            [(fake_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        try:
            chain_append_block(chain, utxo_set, tx)
        except ValueError:
            pass
        assert len(chain) == original_len

    def test_aml_block_rejected(self, genesis_block, keys, blocklist_set):
        alice_sk = keys["alice"][0]
        eve_pk   = keys["eve"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])
        chain = [genesis_block]

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": eve_pk}],
        )
        with pytest.raises(ValueError, match=r"(?i)aml|blocklist"):
            chain_append_block(chain, utxo_set, tx, blocklist=blocklist_set)

    def test_hash_chain_integrity(self, simple_chain):
        """Every block's prev_hash must equal the hash of the preceding block."""
        for i in range(1, len(simple_chain)):
            expected = compute_block_hash(simple_chain[i - 1])
            assert simple_chain[i]["prev_hash"] == expected, (
                f"Block {i} prev_hash mismatch"
            )

    def test_double_spend_rejected(self, genesis_block, keys):
        """Spending the same coin in two consecutive blocks must be rejected."""
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        carol_pk = keys["carol"][1]
        utxo_set = utxo_initialize(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])
        chain = [genesis_block]

        # First spend: valid.
        tx1 = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        chain_append_block(chain, utxo_set, tx1)

        # Second spend of the same coin: must be rejected.
        tx2 = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": carol_pk}],
        )
        with pytest.raises(ValueError):
            chain_append_block(chain, utxo_set, tx2)
