"""
tests/test_dos.py — Denial-of-service robustness tests for miner.py.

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

These tests verify:
  1. Bulk insertion of UTXOs is fast (sub-linear or O(n) overall, not O(n²)).
  2. Lookup of a single UTXO after bulk insertion is fast (O(1) or O(log n)).
  3. Bulk deletion is fast.
  4. The structure remains correct (no missing / phantom entries) under load.

Timing thresholds are intentionally generous — they should pass on any
reasonable O(1) or O(log n) structure but fail catastrophically on O(n)
per-operation implementations.
"""

import time
import pytest

from crypto_utils import keygen
from chain_utils import compute_txid

# from miner import utxo_initialize, utxo_apply_transaction, transaction_validate

from solutions.miner import utxo_initialize, utxo_apply_transaction, transaction_validate

from tests.conftest import _make_signed_tx

# ---------------------------------------------------------------------------
# Parameters
# ---------------------------------------------------------------------------

LARGE_N = 5_000          # Number of UTXOs to insert for bulk tests.
TIME_LIMIT_BULK_S = 2.0  # Wall-clock seconds allowed for LARGE_N insertions.
TIME_LIMIT_LOOKUP_S = 0.01  # Seconds allowed for a single lookup in a large set.


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build_large_utxo_set(n: int) -> tuple[dict, list]:
    """
    Build a UTXO set with exactly n entries and return
    (utxo_set, list_of_outpoints) where every outpoint is currently in the set.

    We use a single genesis transaction with n outputs to one shared public key.
    This is fast (one keygen call, one txid computation) and produces a UTXO
    set of exactly the desired size without any additional EC operations.
    This isolates the data-structure performance from EC key-generation cost.
    """
    _, pk = keygen()
    genesis_tx = {
        "inputs": [],
        "outputs": [{"value": 1, "recipient": pk} for _ in range(n)],
    }
    genesis_block = {"prev_hash": None, "transaction": genesis_tx}
    g_txid = compute_txid(genesis_tx)

    utxo_set = utxo_initialize(genesis_block)
    outpoints = [(g_txid, i) for i in range(n)]

    return utxo_set, outpoints


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestDoSRobustness:
    def test_bulk_insertion_time(self):
        """
        Building a UTXO set with LARGE_N entries must complete within
        TIME_LIMIT_BULK_S seconds on any reasonable implementation.

        An O(n²) implementation (e.g., a list with linear search) will fail
        this test for LARGE_N ≥ 1000.
        """
        start = time.perf_counter()
        utxo_set, _ = _build_large_utxo_set(LARGE_N)
        elapsed = time.perf_counter() - start

        assert len(utxo_set) == LARGE_N, (
            f"Expected {LARGE_N} UTXOs, got {len(utxo_set)}"
        )
        assert elapsed < TIME_LIMIT_BULK_S, (
            f"Bulk insertion of {LARGE_N} UTXOs took {elapsed:.2f}s "
            f"(limit: {TIME_LIMIT_BULK_S}s). "
            "This suggests O(n) or worse per-insertion performance."
        )

    def test_single_lookup_in_large_set(self):
        """
        A membership lookup in a UTXO set of size LARGE_N must be fast.
        O(1) expected for dict; O(log n) for balanced BST. O(n) is too slow.
        """
        utxo_set, outpoints = _build_large_utxo_set(LARGE_N)
        # The last outpoint is guaranteed to be in the set (nothing is spent).
        target = outpoints[-1]

        start = time.perf_counter()
        found = target in utxo_set
        elapsed = time.perf_counter() - start

        assert found, f"Known outpoint {target} not found in UTXO set"
        assert elapsed < TIME_LIMIT_LOOKUP_S, (
            f"Single lookup took {elapsed:.6f}s (limit: {TIME_LIMIT_LOOKUP_S}s)."
        )

    def test_missing_lookup_fast(self):
        """Negative lookup (key not present) must also be fast."""
        utxo_set, _ = _build_large_utxo_set(LARGE_N)
        missing_key = ("z" * 64, 9999)

        start = time.perf_counter()
        found = missing_key in utxo_set
        elapsed = time.perf_counter() - start

        assert not found
        assert elapsed < TIME_LIMIT_LOOKUP_S, (
            f"Negative lookup took {elapsed:.6f}s (limit: {TIME_LIMIT_LOOKUP_S}s)."
        )

    def test_bulk_deletion_time(self):
        """
        Removing LARGE_N // 2 UTXOs must also complete quickly.
        O(n) total deletions × O(1) each = O(n) overall.
        """
        utxo_set, outpoints = _build_large_utxo_set(LARGE_N)
        keys_to_delete = outpoints[: LARGE_N // 2]

        start = time.perf_counter()
        for key in keys_to_delete:
            utxo_set.pop(key, None)
        elapsed = time.perf_counter() - start

        assert elapsed < TIME_LIMIT_BULK_S, (
            f"Bulk deletion of {len(keys_to_delete)} UTXOs took {elapsed:.2f}s "
            f"(limit: {TIME_LIMIT_BULK_S}s)."
        )

    def test_utxo_correctness_under_load(self):
        """
        After many insertions the UTXO set must report correct membership:
        all inserted outpoints must be present; fabricated ones must not be.
        """
        n = 200
        utxo_set, outpoints = _build_large_utxo_set(n)

        assert len(utxo_set) == n, f"Expected {n} UTXOs, got {len(utxo_set)}"

        # All outpoints must be in the set.
        for op in outpoints:
            assert op in utxo_set, f"Outpoint {op} missing from UTXO set"

        # A fabricated key must not be in the set.
        assert ("0" * 64, n + 1) not in utxo_set

    def test_no_phantom_entries_after_apply(self):
        """
        After applying a transaction, the spent outpoints must be gone and
        only the new outpoints must appear.
        """
        sk_a, pk_a = keygen()
        sk_b, pk_b = keygen()

        genesis_tx = {"inputs": [], "outputs": [{"value": 100, "recipient": pk_a}]}
        genesis = {"prev_hash": None, "transaction": genesis_tx}
        g_txid = compute_txid(genesis_tx)

        utxo_set = utxo_initialize(genesis)
        assert (g_txid, 0) in utxo_set

        tx = _make_signed_tx(
            [(g_txid, 0, sk_a)],
            [{"value": 60, "recipient": pk_b}, {"value": 40, "recipient": pk_a}],
        )
        utxo_apply_transaction(utxo_set, tx)
        new_txid = compute_txid(tx)

        assert (g_txid, 0) not in utxo_set, "Spent outpoint still in UTXO set"
        assert (new_txid, 0) in utxo_set, "New outpoint 0 missing"
        assert (new_txid, 1) in utxo_set, "New outpoint 1 missing"
        assert len(utxo_set) == 2  # genesis had 1, removed 1, added 2 → 2

    @pytest.mark.parametrize("n", [100, 500, 1000])
    def test_validate_lookup_scales(self, n):
        """
        The UTXO lookup performed inside transaction_validate must be fast
        regardless of UTXO set size. We time a validate call that fails at
        the nonexistent-UTXO check (check 2) — this exercises only the lookup
        path and avoids any EC operations.
        """
        utxo_set, _ = _build_large_utxo_set(n)

        # Reference a txid that does not exist in the UTXO set.
        fake_txid = "f" * 64
        _, fresh_pk = keygen()
        tx = {
            "inputs": [{"prev_txid": fake_txid, "prev_out_idx": 0, "signature": "aa" * 32}],
            "outputs": [{"value": 1, "recipient": fresh_pk}],
        }

        start = time.perf_counter()
        try:
            transaction_validate(tx, utxo_set, set())
        except ValueError:
            pass  # Expected: nonexistent UTXO.
        elapsed = time.perf_counter() - start

        assert elapsed < 0.1, (
            f"transaction_validate lookup with n={n} took {elapsed:.3f}s. "
            "Lookup should be O(1) or O(log n)."
        )
