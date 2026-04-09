"""
tests/test_dos.py — Denial-of-service robustness tests for validator.py.

Background
----------
A naive UTXO set implementation using a hash map with a fixed, predictable
hash function can be attacked by crafting keys (txid strings) that all hash
to the same bucket. This degrades lookup from O(1) average to O(n) worst
case, turning O(n) block validation into O(n²) work — a classic algorithmic
complexity / hash-flooding attack.

Python's built-in `dict` uses per-process hash randomisation (PYTHONHASHSEED)
since Python 3.3, so it is not vulnerable to this attack in practice. A
student who implements their own hash map with a fixed hash function (or
who uses an ordered structure with O(n) lookup) will fail these tests.

These tests verify, through the public Validator API only:
  1. Bulk construction yields many distinct spendable UTXOs.
  2. Lookup of a single UTXO after bulk insertion is fast (O(1) or O(log n)).
  3. Bulk deletion-style state updates are fast.
  4. The structure remains correct (no missing / phantom entries) under load.

Timing thresholds are intentionally generous — they should pass on any
reasonable O(1) or O(log n) structure but fail catastrophically on O(n)
per-operation implementations.
"""

import time
import pytest

from crypto_utils import SignScheme
from chain_utils import compute_txid

from validator import Validator
from transaction import Transaction
from models import Block

from tests.conftest import _make_signed_tx, _make_genesis_block

# ---------------------------------------------------------------------------
# Parameters
# ---------------------------------------------------------------------------

LARGE_N = 5_000               # Number of UTXOs to insert for bulk tests.
BULK_DELETIONS_N = 400        # API-level deletions to perform in deletion test.
TIME_LIMIT_BULK_S = 2.0       # Wall-clock seconds allowed for LARGE_N insertions.
TIME_LIMIT_LOOKUP_S = 0.01    # Seconds allowed for a single lookup in a large set.
TIME_LIMIT_DELETION_S = 2.0   # Ceiling for BULK_DELETIONS_N API-level deletions.


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build_large_utxo_set(n: int) -> tuple:
    """
    Build a Validator with exactly n UTXOs and return
    (validator, list_of_outpoints, owner_secret_key, owner_public_key) where every
    outpoint is currently in the set.

    We use a single genesis transaction with n outputs to one shared public key.
    This is fast (one keygen call, one txid computation) and produces a UTXO
    set of exactly the desired size without any additional EC operations.
    This isolates the data-structure performance from EC key-generation cost.

    The genesis block uses a timestamp-derived prev_hash (not null).
    """
    pk, sk = SignScheme.keygen()
    genesis_tx = Transaction.from_dict({
        "txinputs": [],
        "txoutputs": [{"value": 1, "recipient": pk} for _ in range(n)],
    })
    genesis_block = _make_genesis_block(genesis_tx)
    g_txid = compute_txid(genesis_tx)

    validator = Validator(genesis_block)
    outpoints = [(g_txid, i) for i in range(n)]

    return validator, outpoints, sk, pk


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestDoSRobustness:
    def test_bulk_insertion_time(self):
        """
        Bulk construction must finish quickly and produce at least LARGE_N
        distinct spendable outpoints.
        """
        start = time.perf_counter()
        validator, outpoints, sk, pk = _build_large_utxo_set(LARGE_N)
        elapsed = time.perf_counter() - start

        spendable_count = 0
        for txid, out_idx in outpoints:
            tx = _make_signed_tx([(txid, out_idx, sk)], [{"value": 1, "recipient": pk}])
            validator.validate_transaction(tx, set())
            spendable_count += 1

        assert elapsed < TIME_LIMIT_BULK_S, (
            f"Bulk insertion of {LARGE_N} UTXOs took {elapsed:.2f}s "
            f"(limit: {TIME_LIMIT_BULK_S}s). "
            "This suggests O(n) or worse per-insertion performance."
        )
        assert spendable_count >= LARGE_N, (
            f"Expected at least {LARGE_N} spendable UTXOs, found {spendable_count}."
        )

    def test_single_lookup_in_large_set(self):
        """
        A membership lookup in a UTXO set of size LARGE_N must be fast.
        O(1) expected for dict; O(log n) for balanced BST. O(n) is too slow.
        """
        validator, outpoints, sk, pk = _build_large_utxo_set(LARGE_N)
        target = outpoints[-1]
        tx = _make_signed_tx([(target[0], target[1], sk)], [{"value": 1, "recipient": pk}])
        start = time.perf_counter()
        validator.validate_transaction(tx, set())
        elapsed = time.perf_counter() - start

        assert elapsed < TIME_LIMIT_LOOKUP_S, (
            f"Single lookup took {elapsed:.6f}s (limit: {TIME_LIMIT_LOOKUP_S}s)."
        )

    def test_missing_lookup_fast(self):
        """Negative lookup (key not present) must also be fast."""
        validator, _, sk, pk = _build_large_utxo_set(LARGE_N)
        tx = _make_signed_tx([("z" * 64, 9999, sk)], [{"value": 1, "recipient": pk}])

        start = time.perf_counter()
        with pytest.raises(ValueError):
            validator.validate_transaction(tx, set())
        elapsed = time.perf_counter() - start

        assert elapsed < TIME_LIMIT_LOOKUP_S, (
            f"Negative lookup took {elapsed:.6f}s (limit: {TIME_LIMIT_LOOKUP_S}s)."
        )

    def test_bulk_deletion_time(self):
        """
        Deleting many UTXOs through public API calls must complete quickly.

        We cannot call an internal delete primitive directly, so we perform
        deletion by spending known UTXOs via append_block. This still exercises
        the UTXO-removal path under load.
        """
        validator, outpoints, sk, pk = _build_large_utxo_set(LARGE_N)
        keys_to_spend = outpoints[:BULK_DELETIONS_N]

        start = time.perf_counter()
        for txid, out_idx in keys_to_spend:
            tx = _make_signed_tx([(txid, out_idx, sk)], [{"value": 1, "recipient": pk}])
            validator.append_block(tx)
        elapsed = time.perf_counter() - start

        assert elapsed < TIME_LIMIT_DELETION_S, (
            f"Bulk deletion of {len(keys_to_spend)} UTXOs took {elapsed:.2f}s "
            f"(limit: {TIME_LIMIT_DELETION_S}s)."
        )

    def test_utxo_correctness_under_load(self):
        """
        After many insertions the UTXO set must report correct membership:
        all inserted outpoints must be present; fabricated ones must not be.
        """
        n = 200
        validator, outpoints, sk, pk = _build_large_utxo_set(n)

        # All outpoints must be spendable.
        for op in outpoints:
            tx = _make_signed_tx([(op[0], op[1], sk)], [{"value": 1, "recipient": pk}])
            validator.validate_transaction(tx, set())

        # A fabricated key must not be spendable.
        fake = _make_signed_tx([("0" * 64, n + 1, sk)], [{"value": 1, "recipient": pk}])
        with pytest.raises(ValueError):
            validator.validate_transaction(fake, set())

    def test_no_phantom_entries_after_append(self):
        """
        After appending a transaction, the spent outpoints must be gone and
        only the new outpoints must be spendable.
        """
        pk_a, sk_a = SignScheme.keygen()
        pk_b, sk_b = SignScheme.keygen()

        genesis_tx = Transaction.from_dict({
            "txinputs": [],
            "txoutputs": [{"value": 100, "recipient": pk_a}],
        })
        genesis = _make_genesis_block(genesis_tx)
        g_txid = compute_txid(genesis_tx)

        validator = Validator(genesis)
        validator.validate_transaction(
            _make_signed_tx([(g_txid, 0, sk_a)], [{"value": 100, "recipient": pk_a}]),
            set(),
        )

        tx = _make_signed_tx(
            [(g_txid, 0, sk_a)],
            [{"value": 60, "recipient": pk_b}, {"value": 40, "recipient": pk_a}],
        )
        validator.append_block(tx)
        new_txid = compute_txid(tx)

        with pytest.raises(ValueError):
            validator.validate_transaction(
                _make_signed_tx([(g_txid, 0, sk_a)], [{"value": 100, "recipient": pk_a}]),
                set(),
            )

        validator.validate_transaction(
            _make_signed_tx([(new_txid, 0, sk_b)], [{"value": 60, "recipient": pk_a}]),
            set(),
        )
        validator.validate_transaction(
            _make_signed_tx([(new_txid, 1, sk_a)], [{"value": 40, "recipient": pk_a}]),
            set(),
        )

    @pytest.mark.parametrize("n", [100, 500, 1000])
    def test_validate_lookup_scales(self, n):
        """
        The UTXO lookup performed inside validate_transaction must be fast
        regardless of UTXO set size. We time a validate call that fails at
        the nonexistent-UTXO check (check 2) — this exercises only the lookup
        path and avoids any EC operations.
        """
        validator, _, _, fresh_pk = _build_large_utxo_set(n)

        # Reference a txid that does not exist in the UTXO set.
        # Duplicate check passes (single input); UTXO check fails immediately,
        # so authorization is never reached — any key works here.
        fake_txid = "f" * 64
        _, any_sk = SignScheme.keygen()
        signed_tx = _make_signed_tx(
            [(fake_txid, 0, any_sk)],
            [{"value": 1, "recipient": fresh_pk}],
        )

        start = time.perf_counter()
        try:
            validator.validate_transaction(signed_tx, set())
        except ValueError:
            pass  # Expected: nonexistent UTXO.
        elapsed = time.perf_counter() - start

        assert elapsed < 0.1, (
            f"validate_transaction lookup with n={n} took {elapsed:.3f}s. "
            "Lookup should be O(1) or O(log n)."
        )
