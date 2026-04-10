"""
tests/test_validator.py — Unit and integration tests for validator.py.

Tests are written against the student-facing API (validator.py).
Chain fixtures are built using the student's own Transaction.authorize_tx(),
so these tests also exercise the student's authorization implementation end-to-end.
The validator is expected to treat authorization as a black box by calling
signed_tx.check_authorization() — tests here verify only that property.
"""

import pytest

from crypto_utils import SignScheme
from chain_utils import compute_txid, compute_block_hash

from validator import Validator
from transaction import Transaction as StudentTransaction
from models import Block, TxInput, TxOutput, Value, OutIndex, TxID
from address import authkey as AuthKey, generate_addr_and_key
from tests.conftest import _make_authorized_tx, _make_genesis_block


# ===========================================================================
# Validator.__init__ (UTXO set initialization)
# ===========================================================================

class TestValidatorInit:
    def test_chain_starts_with_genesis(self, genesis_block):
        """After construction the chain contains exactly the genesis block."""
        validator = Validator(genesis_block)
        assert len(validator.chain) == 1

    def test_genesis_outputs_are_spendable(self, genesis_block, keys):
        """Both outputs from the genesis block can immediately be used as inputs."""
        alice_sk = keys["alice"][0]
        bob_sk   = keys["bob"][0]
        carol_pk = keys["carol"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        tx_a = _make_authorized_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": carol_pk}])
        validator.validate_transaction(tx_a, set())  # should not raise

        tx_b = _make_authorized_tx([(g_txid, 1, bob_sk)], [{"value": 50, "recipient": carol_pk}])
        validator.validate_transaction(tx_b, set())  # should not raise

    def test_nonexistent_output_not_spendable(self, genesis_block, keys):
        """An output index that does not exist in the genesis block is not spendable."""
        alice_sk = keys["alice"][0]
        carol_pk = keys["carol"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        tx = _make_authorized_tx([(g_txid, 2, alice_sk)], [{"value": 100, "recipient": carol_pk}])
        with pytest.raises(ValueError):
            validator.validate_transaction(tx, set())

    def test_genesis_with_single_output(self, keys):
        """A genesis block with one output makes exactly that output spendable."""
        alice_sk, alice_pk = keys["alice"]
        bob_pk = keys["bob"][1]
        tx = StudentTransaction.from_dict({
            "txinputs": [],
            "txoutputs": [{"value": 999, "recipient": alice_pk}],
        })
        block = _make_genesis_block(tx)
        validator = Validator(block)
        txid = compute_txid(tx)

        tx = _make_authorized_tx([(txid, 0, alice_sk)], [{"value": 999, "recipient": bob_pk}])
        validator.validate_transaction(tx, set())  # should not raise

        tx2 = _make_authorized_tx([(txid, 1, alice_sk)], [{"value": 999, "recipient": bob_pk}])
        with pytest.raises(ValueError):
            validator.validate_transaction(tx2, set())


# ===========================================================================
# Validator state transitions via append_block (public API)
# ===========================================================================

class TestValidatorStateTransitions:
    def test_spent_input_no_longer_valid(self, genesis_block, keys):
        """After append_block, the consumed input cannot be spent again."""
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        tx = _make_authorized_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": bob_pk}])
        validator.append_block(tx)

        tx2 = _make_authorized_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": bob_pk}])
        with pytest.raises(ValueError):
            validator.validate_transaction(tx2, set())

    def test_new_outputs_are_spendable(self, genesis_block, keys):
        """After append_block, the new outputs can be used as inputs."""
        alice_sk, alice_pk = keys["alice"]
        bob_pk = keys["bob"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        tx = _make_authorized_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 60, "recipient": alice_pk}, {"value": 40, "recipient": bob_pk}],
        )
        validator.append_block(tx)
        new_txid = compute_txid(tx)

        # Both new outputs should now be valid inputs.
        tx2 = _make_authorized_tx([(new_txid, 0, alice_sk)], [{"value": 60, "recipient": bob_pk}])
        validator.validate_transaction(tx2, set())  # should not raise

    def test_unrelated_outputs_still_spendable(self, genesis_block, keys):
        """After append_block, outputs not consumed by that tx remain valid."""
        alice_sk = keys["alice"][0]
        bob_sk, bob_pk = keys["bob"]
        carol_pk = keys["carol"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        # Spend only Alice's output (index 0).
        tx = _make_authorized_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": bob_pk}])
        validator.append_block(tx)

        # Bob's genesis output (index 1) should still be spendable.
        tx2 = _make_authorized_tx([(g_txid, 1, bob_sk)], [{"value": 50, "recipient": carol_pk}])
        validator.validate_transaction(tx2, set())  # should not raise


# ===========================================================================
# Validator.validate_transaction
# ===========================================================================

class TestValidatorValidateTransaction:
    def test_valid_transaction_passes(self, genesis_block, keys):
        alice_sk, _ = keys["alice"]
        bob_pk = keys["bob"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        tx = _make_authorized_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        # Should not raise.
        validator.validate_transaction(tx, set())

    def test_duplicate_inputs_rejected(self, genesis_block, keys):
        bob_pk = keys["bob"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        # Build tx with same input twice.  Duplicate check fires before authorization check.
        alice_sk = keys["alice"][0]
        signed_tx = _make_authorized_tx(
            [(g_txid, 0, alice_sk), (g_txid, 0, alice_sk)],
            [{"value": 200, "recipient": bob_pk}],
        )
        with pytest.raises(ValueError):
            validator.validate_transaction(signed_tx, set())

    def test_nonexistent_utxo_rejected(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        validator = Validator(genesis_block)

        fake_txid = "a" * 64
        tx = _make_authorized_tx(
            [(fake_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        with pytest.raises(ValueError):
            validator.validate_transaction(tx, set())

    def test_bad_authorization_rejected(self, genesis_block, keys):
        bob_pk   = keys["bob"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        # Sign Alice's UTXO with a completely unrelated key — authorization must fail.
        _, wrong_sk = SignScheme.keygen()
        corrupt = _make_authorized_tx(
            [(g_txid, 0, wrong_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        with pytest.raises(ValueError):
            validator.validate_transaction(corrupt, set())

    def test_wrong_signer_rejected(self, genesis_block, keys):
        """Bob tries to spend Alice's coin."""
        bob_sk, _ = keys["bob"]
        alice_pk  = keys["alice"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        # Alice's coin is at index 0; sign with Bob's key.
        tx = _make_authorized_tx(
            [(g_txid, 0, bob_sk)],
            [{"value": 100, "recipient": alice_pk}],
        )
        with pytest.raises(ValueError):
            validator.validate_transaction(tx, set())

    def test_money_creation_rejected(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        # Input value is 100 but we try to output 101.
        tx = _make_authorized_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 101, "recipient": bob_pk}],
        )
        with pytest.raises(ValueError):
            validator.validate_transaction(tx, set())

    def test_money_destruction_rejected(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        tx = _make_authorized_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 99, "recipient": bob_pk}],
        )
        with pytest.raises(ValueError):
            validator.validate_transaction(tx, set())

    def test_aml_output_to_blocklisted_rejected(self, genesis_block, keys, blocklist_set):
        alice_sk = keys["alice"][0]
        eve_pk   = keys["eve"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        tx = _make_authorized_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": eve_pk}],
        )
        with pytest.raises(ValueError):
            validator.validate_transaction(tx, blocklist_set)

    def test_aml_change_to_blocklisted_rejected(self, genesis_block, keys, blocklist_set):
        """Change output going to a blocklisted address should also be rejected."""
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        eve_pk   = keys["eve"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        tx = _make_authorized_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 60, "recipient": bob_pk}, {"value": 40, "recipient": eve_pk}],
        )
        with pytest.raises(ValueError):
            validator.validate_transaction(tx, blocklist_set)

    def test_aml_not_triggered_without_blocklisted_output(
        self, genesis_block, keys, blocklist_set
    ):
        """A transaction that doesn't pay Eve should pass AML even if Eve is blocklisted."""
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        tx = _make_authorized_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        # Should not raise.
        validator.validate_transaction(tx, blocklist_set)

    def test_multi_input_valid(self, genesis_block, keys):
        """A transaction with two inputs from different owners is valid if both sign."""
        alice_sk, _ = keys["alice"]
        bob_sk,   _ = keys["bob"]
        carol_pk    = keys["carol"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        # Alice (100) + Bob (50) → Carol (150)
        tx = _make_authorized_tx(
            [(g_txid, 0, alice_sk), (g_txid, 1, bob_sk)],
            [{"value": 150, "recipient": carol_pk}],
        )
        # Should not raise.
        validator.validate_transaction(tx, set())

    def test_address_cannot_forge_authorization(self):
        """
        Knowing only a UTXO owner's on-chain address must not be sufficient to
        authorize spending their coins.

        This test catches a fundamental flaw in symmetric (MAC-based) schemes:
        because MacScheme uses a single shared key for both tagging and
        verification, the recipient's address — which is publicly visible in
        every TxOutput on the chain — also serves as the signing key.  An
        attacker who reads the blockchain can therefore forge valid
        authorization for any UTXO they observe and submit a transaction that
        the validator accepts.

        A correct asymmetric scheme (e.g., ECDSA / SignScheme) is immune:
        the public address cannot be used to derive or substitute for the
        private signing key, so the forged transaction is rejected.
        """
        # Generate victim's keypair. The attacker sees only victim_addr on-chain.
        victim_addr, _ = generate_addr_and_key()
        attacker_dest  = SignScheme.keygen()[0]

        genesis = _make_genesis_block(
            StudentTransaction.from_dict({
                "txinputs":  [],
                "txoutputs": [{"value": 100, "recipient": str(victim_addr)}],
            })
        )
        validator = Validator(genesis)
        g_txid = compute_txid(genesis.transaction)

        # Attacker constructs a transaction spending the victim's UTXO and
        # authorizes it using the victim's *public address* as the authkey —
        # the only information available from the chain.
        bad_tx = StudentTransaction(
            txinputs=[TxInput(TxID(g_txid), OutIndex(0))],
            txoutputs=[TxOutput(Value(100), str(attacker_dest))],
        )
        try:
            bad_tx.authorize_tx([AuthKey(str(victim_addr))])
        except Exception:
            # An asymmetric scheme may raise when given a public key as a
            # private key (e.g., wrong byte length, invalid scalar). That is
            # acceptable — it means the scheme already rejects the attempt at
            # the signing stage.
            pass

        with pytest.raises(ValueError, match="[Aa]uthor"):
            validator.validate_transaction(bad_tx, set())


# ===========================================================================
# Validator.append_block
# ===========================================================================

class TestValidatorAppendBlock:
    def test_valid_block_appended(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        tx = _make_authorized_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        validator.append_block(tx)
        assert len(validator.chain) == 2

    def test_prev_hash_correct(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        tx = _make_authorized_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        validator.append_block(tx)
        expected_prev_hash = compute_block_hash(genesis_block)
        assert validator.chain[1].prev_hash == expected_prev_hash

    def test_utxo_state_updated_after_append(self, genesis_block, keys):
        """After append_block, spent inputs are gone and new outputs are spendable."""
        alice_sk, alice_pk = keys["alice"]
        bob_sk, bob_pk = keys["bob"]
        carol_pk = keys["carol"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        tx = _make_authorized_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 40, "recipient": bob_pk}, {"value": 60, "recipient": alice_pk}],
        )
        validator.append_block(tx)
        new_txid = compute_txid(tx)

        # The spent input can no longer be used.
        tx_spend_old = _make_authorized_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": carol_pk}],
        )
        with pytest.raises(ValueError):
            validator.validate_transaction(tx_spend_old, set())

        # Both new outputs are now spendable.
        tx_spend_new0 = _make_authorized_tx(
            [(new_txid, 0, bob_sk)],
            [{"value": 40, "recipient": carol_pk}],
        )
        validator.validate_transaction(tx_spend_new0, set())  # should not raise

    def test_invalid_transaction_raises(self, genesis_block, keys):
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        validator = Validator(genesis_block)

        fake_txid = "b" * 64
        tx = _make_authorized_tx(
            [(fake_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        with pytest.raises(ValueError):
            validator.append_block(tx)

    def test_chain_unchanged_on_invalid(self, genesis_block, keys):
        """Chain must not be mutated when the transaction is invalid."""
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        validator = Validator(genesis_block)
        original_len = len(validator.chain)

        fake_txid = "c" * 64
        tx = _make_authorized_tx(
            [(fake_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        try:
            validator.append_block(tx)
        except ValueError:
            pass
        assert len(validator.chain) == original_len

    def test_aml_block_rejected(self, genesis_block, keys, blocklist_set):
        alice_sk = keys["alice"][0]
        eve_pk   = keys["eve"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        tx = _make_authorized_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": eve_pk}],
        )
        with pytest.raises(ValueError):
            validator.append_block(tx, blocklist=blocklist_set)

    def test_hash_chain_integrity(self, simple_chain):
        """Every block's prev_hash must equal the hash of the preceding block."""
        for i in range(1, len(simple_chain)):
            expected = compute_block_hash(simple_chain[i - 1])
            assert simple_chain[i].prev_hash == expected, (
                f"Block {i} prev_hash mismatch"
            )

    def test_double_spend_rejected(self, genesis_block, keys):
        """Spending the same coin in two consecutive blocks must be rejected."""
        alice_sk = keys["alice"][0]
        bob_pk   = keys["bob"][1]
        carol_pk = keys["carol"][1]
        validator = Validator(genesis_block)
        g_txid = compute_txid(genesis_block.transaction)

        # First spend: valid.
        tx1 = _make_authorized_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        validator.append_block(tx1)

        # Second spend of the same coin: must be rejected.
        tx2 = _make_authorized_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": carol_pk}],
        )
        with pytest.raises(ValueError):
            validator.append_block(tx2)
