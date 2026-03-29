"""
tests/test_miner.py — Unit and integration tests for miner.py.

Tests are written against the student-facing API (miner.py).
For grading, swap the import to solutions.miner to verify the reference solution,
or keep it as-is to run against student submissions.
"""

import pytest

from crypto_utils import sign
from chain_utils import compute_txid, compute_block_hash, compute_signing_bytes

# ---------------------------------------------------------------------------
# Toggle between student submission and reference solution:
# ---------------------------------------------------------------------------
# from miner import Miner

from solutions.miner import Miner

from tests.conftest import _make_signed_tx


# ===========================================================================
# Miner.__init__ (UTXO set initialization)
# ===========================================================================

class TestMinerInit:
    def test_chain_starts_with_genesis(self, genesis_block):
        """After construction the chain contains exactly the genesis block."""
        miner = Miner(genesis_block)
        assert len(miner.chain) == 1

    def test_genesis_outputs_are_spendable(self, genesis_block, keys):
        """Both outputs from the genesis block can immediately be used as inputs."""
        alice_sk = keys["alice"][0]
        bob_sk   = keys["bob"][0]
        carol_pk = keys["carol"][1]
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx_a = _make_signed_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": carol_pk}])
        miner.validate_transaction(tx_a, set())  # should not raise

        tx_b = _make_signed_tx([(g_txid, 1, bob_sk)], [{"value": 50, "recipient": carol_pk}])
        miner.validate_transaction(tx_b, set())  # should not raise

    def test_nonexistent_output_not_spendable(self, genesis_block, keys):
        """An output index that does not exist in the genesis block is not spendable."""
        alice_sk = keys["alice"][0]
        carol_pk = keys["carol"][1]
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx([(g_txid, 2, alice_sk)], [{"value": 100, "recipient": carol_pk}])
        with pytest.raises(ValueError):
            miner.validate_transaction(tx, set())

    def test_genesis_with_single_output(self, keys):
        """A genesis block with one output makes exactly that output spendable."""
        alice_sk, alice_pk = keys["alice"]
        bob_pk = keys["bob"][1]
        block = {"prev_hash": None, "transaction": {
            "inputs": [],
            "outputs": [{"value": 999, "recipient": alice_pk}],
        }}
        miner = Miner(block)
        txid = compute_txid(block["transaction"])

        tx = _make_signed_tx([(txid, 0, alice_sk)], [{"value": 999, "recipient": bob_pk}])
        miner.validate_transaction(tx, set())  # should not raise

        tx2 = _make_signed_tx([(txid, 1, alice_sk)], [{"value": 999, "recipient": bob_pk}])
        with pytest.raises(ValueError):
            miner.validate_transaction(tx2, set())


# ===========================================================================
# Miner.apply_transaction
# ===========================================================================

class TestMinerApplyTransaction:
    def test_spent_input_no_longer_valid(self, genesis_block, keys):
        """After apply_transaction, the consumed input cannot be spent again."""
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": bob_pk}])
        miner.apply_transaction(tx)

        tx2 = _make_signed_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": bob_pk}])
        with pytest.raises(ValueError):
            miner.validate_transaction(tx2, set())

    def test_new_outputs_are_spendable(self, genesis_block, keys):
        """After apply_transaction, the new outputs can be used as inputs."""
        alice_sk, alice_pk = keys["alice"]
        bob_pk = keys["bob"][1]
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 60, "recipient": alice_pk}, {"value": 40, "recipient": bob_pk}],
        )
        miner.apply_transaction(tx)
        new_txid = compute_txid(tx)

        # Both new outputs should now be valid inputs.
        tx2 = _make_signed_tx([(new_txid, 0, alice_sk)], [{"value": 60, "recipient": bob_pk}])
        miner.validate_transaction(tx2, set())  # should not raise

    def test_unrelated_outputs_still_spendable(self, genesis_block, keys):
        """After apply_transaction, outputs not consumed by that tx remain valid."""
        alice_sk = keys["alice"][0]
        bob_sk, bob_pk = keys["bob"]
        carol_pk = keys["carol"][1]
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        # Spend only Alice's output (index 0).
        tx = _make_signed_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": bob_pk}])
        miner.apply_transaction(tx)

        # Bob's genesis output (index 1) should still be spendable.
        tx2 = _make_signed_tx([(g_txid, 1, bob_sk)], [{"value": 50, "recipient": carol_pk}])
        miner.validate_transaction(tx2, set())  # should not raise


# ===========================================================================
# Miner.validate_transaction
# ===========================================================================

class TestMinerValidateTransaction:
    def test_valid_transaction_passes(self, genesis_block, keys):
        alice_sk, _ = keys["alice"]
        bob_pk = keys["bob"][1]
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        # Should not raise.
        miner.validate_transaction(tx, set())

    def test_duplicate_inputs_rejected(self, genesis_block, keys):
        bob_pk = keys["bob"][1]
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        # Build tx with same input twice but matching output sum.
        tx = {
            "inputs": [
                {"prev_txid": g_txid, "prev_out_idx": 0, "signature": "aa"},
                {"prev_txid": g_txid, "prev_out_idx": 0, "signature": "aa"},
            ],
            "outputs": [{"value": 200, "recipient": bob_pk}],
        }
        with pytest.raises(ValueError, match=r"(?i)duplic"):
            miner.validate_transaction(tx, set())

    def test_nonexistent_utxo_rejected(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        miner = Miner(genesis_block)

        fake_txid = "a" * 64
        tx = _make_signed_tx(
            [(fake_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        with pytest.raises(ValueError):
            miner.validate_transaction(tx, set())

    def test_bad_signature_rejected(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        # Corrupt the signature.
        tx["inputs"][0]["signature"] = "deadbeef" * 16
        with pytest.raises(ValueError):
            miner.validate_transaction(tx, set())

    def test_wrong_signer_rejected(self, genesis_block, keys):
        """Bob tries to spend Alice's coin."""
        bob_sk, _ = keys["bob"]
        alice_pk  = keys["alice"][1]
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        # Alice's coin is at index 0; sign with Bob's key.
        tx = _make_signed_tx(
            [(g_txid, 0, bob_sk)],
            [{"value": 100, "recipient": alice_pk}],
        )
        with pytest.raises(ValueError):
            miner.validate_transaction(tx, set())

    def test_money_creation_rejected(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        # Input value is 100 but we try to output 101.
        tx = {
            "inputs": [
                {"prev_txid": g_txid, "prev_out_idx": 0, "signature": None}
            ],
            "outputs": [{"value": 101, "recipient": bob_pk}],
        }
        signing_bytes = compute_signing_bytes(tx)
        tx["inputs"][0]["signature"] = sign(alice_sk, signing_bytes)
        with pytest.raises(ValueError):
            miner.validate_transaction(tx, set())

    def test_money_destruction_rejected(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = {
            "inputs": [{"prev_txid": g_txid, "prev_out_idx": 0, "signature": None}],
            "outputs": [{"value": 99, "recipient": bob_pk}],
        }
        signing_bytes = compute_signing_bytes(tx)
        tx["inputs"][0]["signature"] = sign(alice_sk, signing_bytes)
        with pytest.raises(ValueError):
            miner.validate_transaction(tx, set())

    def test_aml_output_to_blocklisted_rejected(self, genesis_block, keys, blocklist_set):
        alice_sk = keys["alice"][0]
        eve_pk   = keys["eve"][1]
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": eve_pk}],
        )
        with pytest.raises(ValueError, match=r"(?i)aml|blocklist"):
            miner.validate_transaction(tx, blocklist_set)

    def test_aml_change_to_blocklisted_rejected(self, genesis_block, keys, blocklist_set):
        """Change output going to a blocklisted address should also be rejected."""
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        eve_pk   = keys["eve"][1]
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 60, "recipient": bob_pk}, {"value": 40, "recipient": eve_pk}],
        )
        with pytest.raises(ValueError, match=r"(?i)aml|blocklist"):
            miner.validate_transaction(tx, blocklist_set)

    def test_aml_not_triggered_without_blocklisted_output(
        self, genesis_block, keys, blocklist_set
    ):
        """A transaction that doesn't pay Eve should pass AML even if Eve is blocklisted."""
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        # Should not raise.
        miner.validate_transaction(tx, blocklist_set)

    def test_multi_input_valid(self, genesis_block, keys):
        """A transaction with two inputs from different owners is valid if both sign."""
        alice_sk, _ = keys["alice"]
        bob_sk,   _ = keys["bob"]
        carol_pk    = keys["carol"][1]
        miner = Miner(genesis_block)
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
        miner.validate_transaction(tx, set())


# ===========================================================================
# Miner.append_block
# ===========================================================================

class TestMinerAppendBlock:
    def test_valid_block_appended(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        miner.append_block(tx)
        assert len(miner.chain) == 2

    def test_prev_hash_correct(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        miner.append_block(tx)
        expected_prev_hash = compute_block_hash(genesis_block)
        assert miner.chain[1]["prev_hash"] == expected_prev_hash

    def test_utxo_state_updated_after_append(self, genesis_block, keys):
        """After append_block, spent inputs are gone and new outputs are spendable."""
        alice_sk, alice_pk = keys["alice"]
        bob_sk, bob_pk = keys["bob"]
        carol_pk = keys["carol"][1]
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 40, "recipient": bob_pk}, {"value": 60, "recipient": alice_pk}],
        )
        miner.append_block(tx)
        new_txid = compute_txid(tx)

        # The spent input can no longer be used.
        tx_spend_old = _make_signed_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": carol_pk}])
        with pytest.raises(ValueError):
            miner.validate_transaction(tx_spend_old, set())

        # Both new outputs are now spendable.
        tx_spend_new0 = _make_signed_tx([(new_txid, 0, bob_sk)], [{"value": 40, "recipient": carol_pk}])
        miner.validate_transaction(tx_spend_new0, set())  # should not raise

    def test_invalid_transaction_raises(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        miner = Miner(genesis_block)

        fake_txid = "b" * 64
        tx = _make_signed_tx(
            [(fake_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        with pytest.raises(ValueError):
            miner.append_block(tx)

    def test_chain_unchanged_on_invalid(self, genesis_block, keys):
        """Chain must not be mutated when the transaction is invalid."""
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        miner = Miner(genesis_block)
        original_len = len(miner.chain)

        fake_txid = "c" * 64
        tx = _make_signed_tx(
            [(fake_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        try:
            miner.append_block(tx)
        except ValueError:
            pass
        assert len(miner.chain) == original_len

    def test_aml_block_rejected(self, genesis_block, keys, blocklist_set):
        alice_sk = keys["alice"][0]
        eve_pk   = keys["eve"][1]
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": eve_pk}],
        )
        with pytest.raises(ValueError, match=r"(?i)aml|blocklist"):
            miner.append_block(tx, blocklist=blocklist_set)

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
        miner = Miner(genesis_block)
        g_txid = compute_txid(genesis_block["transaction"])

        # First spend: valid.
        tx1 = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        miner.append_block(tx1)

        # Second spend of the same coin: must be rejected.
        tx2 = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": carol_pk}],
        )
        with pytest.raises(ValueError):
            miner.append_block(tx2)
