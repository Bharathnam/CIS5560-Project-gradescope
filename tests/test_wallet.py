"""
tests/test_wallet.py — Unit and integration tests for wallet.py.

Tests are written against the student-facing API (wallet.py).
For grading, swap the import to solutions.wallet.
"""

import time

import pytest

from crypto_utils import keygen
from chain_utils import compute_txid, compute_block_hash

# ---------------------------------------------------------------------------
# Toggle between student submission and reference solution:
# ---------------------------------------------------------------------------
# from wallet import Wallet

from solutions.wallet import Wallet


# ===========================================================================
# Wallet.create / Wallet.save (wallet file format)
# ===========================================================================

class TestWalletCreate:
    def test_save_returns_dict(self):
        wf = Wallet.create("hunter2").save("hunter2")
        assert isinstance(wf, dict)

    def test_required_fields_present(self):
        wf = Wallet.create("pass").save("pass")
        for field in ("version", "kdf", "kdf_params", "salt", "nonce", "ciphertext"):
            assert field in wf, f"Missing field: {field}"

    def test_version_is_1(self):
        assert Wallet.create("x").save("x")["version"] == 1

    def test_kdf_is_scrypt(self):
        assert Wallet.create("x").save("x")["kdf"] == "scrypt"

    def test_kdf_params_correct(self):
        params = Wallet.create("x").save("x")["kdf_params"]
        assert params == {"n": 16384, "r": 8, "p": 1}

    def test_salt_is_hex_string(self):
        salt = Wallet.create("x").save("x")["salt"]
        assert isinstance(salt, str)
        bytes.fromhex(salt)  # raises if not valid hex

    def test_salt_is_16_bytes(self):
        salt = Wallet.create("x").save("x")["salt"]
        assert len(bytes.fromhex(salt)) == 16

    def test_nonce_is_12_bytes(self):
        nonce = Wallet.create("x").save("x")["nonce"]
        assert len(bytes.fromhex(nonce)) == 12

    def test_two_wallets_have_different_salts(self):
        wf1 = Wallet.create("same_pass").save("same_pass")
        wf2 = Wallet.create("same_pass").save("same_pass")
        assert wf1["salt"] != wf2["salt"]

    def test_two_wallets_have_different_keys(self):
        w1 = Wallet.create("p")
        w2 = Wallet.create("p")
        assert w1.get_public_key() != w2.get_public_key()


# ===========================================================================
# Wallet.load
# ===========================================================================

class TestWalletLoad:
    def test_load_correct_passphrase(self):
        wf = Wallet.create("correct").save("correct")
        w = Wallet.load(wf, "correct")
        assert isinstance(w, Wallet)
        assert isinstance(w.get_secret_key(), str)
        assert isinstance(w.get_public_key(), str)

    def test_secret_key_hex_format(self):
        wf = Wallet.create("p").save("p")
        w = Wallet.load(wf, "p")
        sk_bytes = bytes.fromhex(w.get_secret_key())
        assert len(sk_bytes) == 32

    def test_public_key_hex_format(self):
        wf = Wallet.create("p").save("p")
        w = Wallet.load(wf, "p")
        pk_bytes = bytes.fromhex(w.get_public_key())
        assert len(pk_bytes) == 33

    def test_public_key_compressed_prefix(self):
        """Compressed secp256k1 public keys start with 02 or 03."""
        wf = Wallet.create("p").save("p")
        w = Wallet.load(wf, "p")
        prefix = w.get_public_key()[:2]
        assert prefix in ("02", "03")

    def test_wrong_passphrase_raises(self):
        wf = Wallet.create("correct").save("correct")
        with pytest.raises(ValueError):
            Wallet.load(wf, "wrong")

    def test_round_trip_preserves_keys(self):
        w0 = Wallet.create("roundtrip")
        wf = w0.save("roundtrip")
        w1 = Wallet.load(wf, "roundtrip")
        w2 = Wallet.load(wf, "roundtrip")
        assert w1.get_secret_key() == w2.get_secret_key()
        assert w1.get_public_key() == w2.get_public_key()

    def test_empty_passphrase_works(self):
        wf = Wallet.create("").save("")
        w = Wallet.load(wf, "")
        assert isinstance(w.get_public_key(), str)

    def test_unicode_passphrase_works(self):
        wf = Wallet.create("🔑passphrase").save("🔑passphrase")
        w = Wallet.load(wf, "🔑passphrase")
        assert isinstance(w.get_public_key(), str)


# ===========================================================================
# Wallet.save
# ===========================================================================

class TestWalletSave:
    def test_save_then_load(self):
        original = Wallet.create("p")
        saved_wf = original.save("newpass")
        recovered = Wallet.load(saved_wf, "newpass")
        assert recovered.get_secret_key() == original.get_secret_key()
        assert recovered.get_public_key() == original.get_public_key()

    def test_save_produces_fresh_salt(self):
        w = Wallet.create("p")
        wf1 = w.save("p")
        wf2 = w.save("p")
        assert wf1["salt"] != wf2["salt"]

    def test_save_wrong_passphrase_cant_open(self):
        w = Wallet.create("p")
        saved_wf = w.save("newpass")
        with pytest.raises(ValueError):
            Wallet.load(saved_wf, "oldpass")


# ===========================================================================
# Wallet.scan_for_coins
# ===========================================================================

class TestWalletScanForCoins:
    def test_returns_list(self, simple_chain, keys):
        alice_sk, alice_pk = keys["alice"]
        wallet = Wallet(alice_sk, alice_pk)
        result = wallet.scan_for_coins(simple_chain)
        assert isinstance(result, list)

    def test_scan_finds_no_coins_for_wrong_key(self, simple_chain):
        sk, pk = keygen()
        wallet = Wallet(sk, pk)
        result = wallet.scan_for_coins(simple_chain)
        assert result == []

    def test_genesis_coins_found_before_spent(self, genesis_block, keys):
        """Before any spending, Alice should see her genesis coin."""
        alice_sk, alice_pk = keys["alice"]
        wallet = Wallet(alice_sk, alice_pk)
        result = wallet.scan_for_coins([genesis_block])
        assert len(result) == 1
        assert result[0]["value"] == 100
        assert result[0]["recipient"] == alice_pk

    def test_spent_coin_not_returned(self, simple_chain, keys):
        """
        In simple_chain, Alice's genesis 100 was spent in block 1.
        Her block-1 change (60) was spent in block 4.
        Alice should have 0 UTXOs after the full chain.
        """
        alice_sk, alice_pk = keys["alice"]
        wallet = Wallet(alice_sk, alice_pk)
        result = wallet.scan_for_coins(simple_chain)
        assert result == []

    def test_bob_has_correct_utxos(self, simple_chain, keys):
        """
        Bob's UTXOs after simple_chain:
          - tx2 out1: 20  (Bob's change from spending genesis 50)
        The 40 Bob received in block 1 was spent in block 3.
        """
        bob_sk, bob_pk = keys["bob"]
        wallet = Wallet(bob_sk, bob_pk)
        result = wallet.scan_for_coins(simple_chain)
        assert len(result) == 1
        assert result[0]["value"] == 20

    def test_carol_has_two_utxos(self, simple_chain, keys):
        """Carol receives coins in block 2 (30) and block 4 (60)."""
        carol_sk, carol_pk = keys["carol"]
        wallet = Wallet(carol_sk, carol_pk)
        result = wallet.scan_for_coins(simple_chain)
        values = sorted(r["value"] for r in result)
        assert values == [30, 60]

    def test_utxo_dict_has_required_fields(self, genesis_block, keys):
        alice_sk, alice_pk = keys["alice"]
        wallet = Wallet(alice_sk, alice_pk)
        result = wallet.scan_for_coins([genesis_block])
        assert len(result) == 1
        utxo = result[0]
        for field in ("txid", "out_idx", "value", "recipient"):
            assert field in utxo, f"Missing field: {field}"

    def test_utxo_txid_correct(self, genesis_block, keys):
        alice_sk, alice_pk = keys["alice"]
        wallet = Wallet(alice_sk, alice_pk)
        result = wallet.scan_for_coins([genesis_block])
        expected_txid = compute_txid(genesis_block["transaction"])
        assert result[0]["txid"] == expected_txid

    def test_utxo_out_idx_correct(self, genesis_block, keys):
        """Alice's genesis coin is at index 0."""
        alice_sk, alice_pk = keys["alice"]
        wallet = Wallet(alice_sk, alice_pk)
        result = wallet.scan_for_coins([genesis_block])
        assert result[0]["out_idx"] == 0

        bob_sk, bob_pk = keys["bob"]
        wallet_bob = Wallet(bob_sk, bob_pk)
        result_bob = wallet_bob.scan_for_coins([genesis_block])
        assert result_bob[0]["out_idx"] == 1


# ===========================================================================
# Wallet.classify_coins_by_taint
# ===========================================================================

class TestWalletClassifyByTaint:
    def test_returns_tainted_and_untainted_keys(self, aml_chain, keys, blocklist_set):
        bob_sk, bob_pk = keys["bob"]
        wallet = Wallet(bob_sk, bob_pk)
        wallet.scan_for_coins(aml_chain)
        result = wallet.classify_coins_by_taint(aml_chain, blocklist_set)
        assert "tainted" in result
        assert "untainted" in result

    def test_untainted_coins_from_clean_genesis(self, simple_chain, keys):
        """
        In simple_chain there is no blocklist source, so no coins are tainted
        regardless of the blocklist.
        """
        bob_sk, bob_pk = keys["bob"]
        wallet = Wallet(bob_sk, bob_pk)
        owned = wallet.scan_for_coins(simple_chain)
        result = wallet.classify_coins_by_taint(simple_chain, set())
        assert result["tainted"] == []
        assert len(result["untainted"]) == len(owned)

    def test_all_clean_with_empty_blocklist(self, aml_chain, keys):
        bob_sk, bob_pk = keys["bob"]
        wallet = Wallet(bob_sk, bob_pk)
        wallet.scan_for_coins(aml_chain)
        result = wallet.classify_coins_by_taint(aml_chain, set())
        assert result["tainted"] == []

    def test_bob_has_one_tainted_one_untainted(self, aml_chain, keys, blocklist_set):
        """
        In aml_chain:
          - Bob receives 40 from Alice (clean) → untainted
          - Bob receives 25 from Dave who had tainted coins → tainted
        """
        bob_sk, bob_pk = keys["bob"]
        wallet = Wallet(bob_sk, bob_pk)
        wallet.scan_for_coins(aml_chain)
        result = wallet.classify_coins_by_taint(aml_chain, blocklist_set)
        assert len(result["tainted"]) == 1
        assert len(result["untainted"]) == 1
        assert result["tainted"][0]["value"] == 25
        assert result["untainted"][0]["value"] == 40

    def test_carol_coin_is_tainted(self, aml_chain, keys, blocklist_set):
        """
        Carol received 50 from Eve (blocklisted in genesis); she then split it
        and kept 25 change. That 25 is tainted.
        """
        carol_sk, carol_pk = keys["carol"]
        wallet = Wallet(carol_sk, carol_pk)
        wallet.scan_for_coins(aml_chain)
        result = wallet.classify_coins_by_taint(aml_chain, blocklist_set)
        assert len(result["tainted"]) == 1
        assert result["tainted"][0]["value"] == 25
        assert result["untainted"] == []

    def test_dave_coin_is_untainted(self, aml_chain, keys, blocklist_set):
        """
        Dave receives 60 directly from Alice (clean coins). He also had 25
        tainted coins (already spent). His only UTXO is the 60, which is clean.
        """
        dave_sk, dave_pk = keys["dave"]
        wallet = Wallet(dave_sk, dave_pk)
        wallet.scan_for_coins(aml_chain)
        result = wallet.classify_coins_by_taint(aml_chain, blocklist_set)
        assert len(result["untainted"]) == 1
        assert result["untainted"][0]["value"] == 60
        assert result["tainted"] == []

    def test_empty_owned_utxos(self, aml_chain, blocklist_set):
        sk, pk = keygen()
        wallet = Wallet(sk, pk)
        wallet.scan_for_coins(aml_chain)
        result = wallet.classify_coins_by_taint(aml_chain, blocklist_set)
        assert result["tainted"] == []
        assert result["untainted"] == []

    def test_all_utxos_classified(self, aml_chain, keys, blocklist_set):
        """Every owned UTXO must appear in exactly one of the two lists."""
        bob_sk, bob_pk = keys["bob"]
        wallet = Wallet(bob_sk, bob_pk)
        owned = wallet.scan_for_coins(aml_chain)
        result = wallet.classify_coins_by_taint(aml_chain, blocklist_set)
        all_classified = result["tainted"] + result["untainted"]
        assert len(all_classified) == len(owned)

    def test_direct_blocklisted_recipient_is_tainted(self, aml_chain, keys, blocklist_set):
        """
        Any coin whose direct recipient is on the blocklist should be tainted.
        We verify via the genesis AML block: Eve's genesis output would be tainted
        if she hadn't spent it (but we can check the logic through Carol's trace).
        """
        # Indirect test: Carol's coins trace back to Eve's genesis output.
        carol_sk, carol_pk = keys["carol"]
        wallet = Wallet(carol_sk, carol_pk)
        owned = wallet.scan_for_coins(aml_chain)
        result = wallet.classify_coins_by_taint(aml_chain, blocklist_set)
        # All Carol's coins should be tainted.
        assert all(u in result["tainted"] for u in owned)

    def test_second_call_same_blocklist_no_recompute(self, aml_chain, keys, blocklist_set):
        """
        A second classify call with the same blocklist must produce the same
        result without re-investigating any coin (all statuses are already
        resolved from the first call).
        """
        bob_sk, bob_pk = keys["bob"]
        wallet = Wallet(bob_sk, bob_pk)
        wallet.scan_for_coins(aml_chain)
        result1 = wallet.classify_coins_by_taint(aml_chain, blocklist_set)
        result2 = wallet.classify_coins_by_taint(aml_chain, blocklist_set)
        assert len(result1["tainted"]) == len(result2["tainted"])
        assert len(result1["untainted"]) == len(result2["untainted"])


# ===========================================================================
# Wallet head tracking and incremental scan
# ===========================================================================

class TestWalletHeadTracking:
    def test_head_is_none_on_new_wallet(self, keys):
        """A freshly constructed wallet has no saved head."""
        sk, pk = keys["alice"]
        wallet = Wallet(sk, pk)
        assert wallet.get_head() is None

    def test_head_updated_after_scan(self, simple_chain, keys):
        """After scanning, head equals the hash of the last block in the chain."""
        alice_sk, alice_pk = keys["alice"]
        wallet = Wallet(alice_sk, alice_pk)
        wallet.scan_for_coins(simple_chain)
        assert wallet.get_head() == compute_block_hash(simple_chain[-1])

    def test_incremental_scan_correct_results(self, simple_chain, keys):
        """
        Scanning a chain in two incremental steps must yield the same UTXOs
        as a single full scan.
        """
        carol_sk, carol_pk = keys["carol"]

        # Full scan in one call.
        wallet_full = Wallet(carol_sk, carol_pk)
        full_result = wallet_full.scan_for_coins(simple_chain)

        # Incremental: first scan up to block 2, then the rest.
        wallet_inc = Wallet(carol_sk, carol_pk)
        wallet_inc.scan_for_coins(simple_chain[:3])
        inc_result = wallet_inc.scan_for_coins(simple_chain)

        assert sorted(u["txid"] for u in inc_result) == sorted(u["txid"] for u in full_result)

    def test_missing_head_raises_value_error(self, simple_chain, keys):
        """
        If the wallet's saved head is not found anywhere in the provided chain,
        scan_for_coins must raise ValueError.
        """
        alice_sk, alice_pk = keys["alice"]
        wallet = Wallet(alice_sk, alice_pk)
        wallet.scan_for_coins(simple_chain)  # sets head to tip of simple_chain

        # Build a completely different chain that shares no blocks.
        other_genesis = {"prev_hash": None, "transaction": {"inputs": [], "outputs": []}}
        other_chain = [other_genesis]

        with pytest.raises(ValueError):
            wallet.scan_for_coins(other_chain)

    def test_incremental_scan_significantly_faster(self, large_chain_and_head, keys):
        """
        Scanning just the 1-block diff must be dramatically faster than scanning
        the full 501-block chain from scratch.

        A correct implementation searches backward from the chain tip to find the
        saved head in O(diff_size) time, then processes only the new blocks.
        An O(N) full rescan will be at least 10× slower for a 500-filler-block chain.
        """
        full_chain, pre_scan_chain = large_chain_and_head
        alice_sk, alice_pk = keys["alice"]

        # Wallet A: pre-scan the 500 filler blocks so its head is at block 499.
        wallet_incremental = Wallet(alice_sk, alice_pk)
        wallet_incremental.scan_for_coins(pre_scan_chain)

        # Wallet B: fresh, will perform a full scan of all 501 blocks.
        wallet_full = Wallet(alice_sk, alice_pk)

        # Time the incremental scan (processes only 1 new block).
        t0 = time.perf_counter()
        result_inc = wallet_incremental.scan_for_coins(full_chain)
        t_incremental = time.perf_counter() - t0

        # Time the full scan (processes all 501 blocks).
        t0 = time.perf_counter()
        result_full = wallet_full.scan_for_coins(full_chain)
        t_full = time.perf_counter() - t0

        # Both scans must find Alice's single coin.
        assert len(result_inc) == 1
        assert len(result_full) == 1
        assert result_inc[0]["value"] == 42
        assert result_full[0]["value"] == 42

        # The full scan must be at least 10× slower than the incremental scan,
        # demonstrating that the implementation avoids rescanning old blocks.
        assert t_full > t_incremental * 10, (
            f"Full scan ({t_full:.4f}s) was not >10× slower than incremental "
            f"({t_incremental:.4f}s). Did you implement head-based scanning?"
        )


# ===========================================================================
# Taint classification — runtime / efficiency tests
# ===========================================================================

class TestWalletTaintEfficiency:
    """
    Each test places a 500-block filler suffix on the chain to make the
    tx_map build measurable, then checks that the incremental wallet does
    far less work than a fresh wallet that must classify from scratch.

    The common pattern: once all coins are resolved (no 'unknown' status),
    the implementation must skip building the tx_map entirely.  The three
    tests exercise the three code paths that can produce zero unknowns:
      1. Idempotent call  — same blocklist as last time.
      2. Rule 1 no-op     — removed address was never a culprit.
      3. Rule 2 no-op     — new address added, but all coins are already tainted.
    """

    N_FILLER = 500
    THRESHOLD = 10

    def test_idempotent_call_skips_chain_traversal(self, keys):
        """
        WHAT: A second classify_coins_by_taint call with the same blocklist
        must be dramatically faster than the first call on the same chain.

        WHY THIS MATTERS: A naive implementation re-classifies every coin
        on every call by iterating the full chain to build a tx_map (one
        SHA-256 per block) and then traversing each coin's ancestry. The
        incremental design avoids this by caching taint status in self._utxos.
        After the first call, every coin is either "tainted" or "untainted" —
        none are "unknown". A correct implementation detects that the blocklist
        has not changed (empty diff), finds zero coins with unknown status, and
        returns immediately without touching the chain at all.

        HOW THE TEST WORKS:
          1. Build a 500-block chain where each block is a coinbase transaction
             paying Alice one coin. All 500 coins have no tainted ancestry, so
             the first classify call (with an empty blocklist) marks every coin
             "untainted" and stores that status in self._utxos.
          2. Time a second call with the same (empty) blocklist. Because the
             diff is empty and no coins are "unknown", a correct implementation
             does O(1) work regardless of chain length.
          3. Time a fresh wallet performing its first classify call on the same
             chain. This is the "naive" baseline: it must parse all 500 blocks
             to build the tx_map (500 SHA-256 hashes) then traverse each coin.
          4. Assert the fresh-wallet call is at least 10× slower, proving the
             incremental wallet skipped the chain entirely.
        """
        alice_sk, alice_pk = keys["alice"]

        # 500 coinbase blocks, each paying Alice one coin.
        genesis = {"prev_hash": None, "transaction": {"inputs": [], "outputs": []}}
        chain = [genesis]
        for _ in range(self.N_FILLER):
            chain.append({
                "prev_hash": compute_block_hash(chain[-1]),
                "transaction": {"inputs": [], "outputs": [{"value": 1, "recipient": alice_pk}]},
            })

        # First call: all 500 coins transition from "unknown" → "untainted".
        # After this, self._utxos has no "unknown" entries and self._blocklist = {}.
        wallet = Wallet(alice_sk, alice_pk)
        wallet.scan_for_coins(chain)
        wallet.classify_coins_by_taint(chain, set())

        # Second call (timed): same blocklist → empty diff → zero unknowns → no tx_map built.
        t0 = time.perf_counter()
        wallet.classify_coins_by_taint(chain, set())
        t_smart = time.perf_counter() - t0

        # Naive baseline (timed): fresh wallet, every coin still "unknown",
        # must build the full 500-block tx_map from scratch.
        naive = Wallet(alice_sk, alice_pk)
        naive.scan_for_coins(chain)
        t0 = time.perf_counter()
        naive.classify_coins_by_taint(chain, set())
        t_naive = time.perf_counter() - t0

        assert t_naive > t_smart * self.THRESHOLD, (
            f"Idempotent call ({t_smart:.4f}s) was not >{self.THRESHOLD}× faster than "
            f"fresh classify ({t_naive:.4f}s). Did you skip traversal when no coins are unknown?"
        )

    def test_removing_irrelevant_address_skips_chain_traversal(self, keys):
        """
        WHAT: Removing a blocked address that was never the culprit for any
        owned coin must leave zero coins unknown and skip the tx_map build.

        WHY THIS MATTERS: Rule 1 of the diff logic says: when an address is
        removed from the blocklist, demote to "unknown" only the coins whose
        stored culprit field matches that address. If no coin was ever tainted
        by the removed address, Rule 1 produces no unknowns. A naive
        implementation ignores this and re-classifies every coin anyway.

        HOW THE TEST WORKS:
          1. Build the same 500-block coinbase chain used in Test 1, all
             paying Alice. Alice's coins trace back to coinbase outputs with
             no intermediate transactions, so no coin's ancestry ever passes
             through Eve.
          2. Call classify_coins_by_taint with {eve_pk}. Because no coin
             was paid to Eve at any point in its ancestry, every coin is
             marked "untainted" with culprit=None. Eve appears in the
             blocklist, but she is irrelevant to Alice's coin graph.
          3. Time a call with an empty blocklist (removing Eve). Rule 1
             iterates self._utxos looking for coins with culprit=eve_pk.
             It finds none, so zero coins are demoted to "unknown". With
             no unknowns and no additions (Rule 2 also has nothing to do),
             the implementation must skip the tx_map build entirely.
          4. Time a fresh wallet's first classify call (the naive baseline),
             which must build the 500-block tx_map from scratch.
          5. Assert the fresh-wallet call is at least 10× slower.

        NOTE: This test differs from the idempotent test in that the blocklist
        *does* change (Eve is removed), exercising the Rule 1 code path. The
        efficiency gain comes from Rule 1 correctly finding zero matches rather
        than blindly re-classifying all coins.
        """
        alice_sk, alice_pk = keys["alice"]
        eve_pk = keys["eve"][1]

        # 500 coinbase blocks paying Alice. No transaction ever pays Eve,
        # so no coin will ever have culprit=eve_pk.
        genesis = {"prev_hash": None, "transaction": {"inputs": [], "outputs": []}}
        chain = [genesis]
        for _ in range(self.N_FILLER):
            chain.append({
                "prev_hash": compute_block_hash(chain[-1]),
                "transaction": {"inputs": [], "outputs": [{"value": 1, "recipient": alice_pk}]},
            })

        # First classify: Eve is on the blocklist but irrelevant to Alice's coins.
        # Every coin is traversed, found untainted, stored with culprit=None.
        # self._blocklist is now {eve_pk}.
        wallet = Wallet(alice_sk, alice_pk)
        wallet.scan_for_coins(chain)
        wallet.classify_coins_by_taint(chain, {eve_pk})

        # Timed call: remove Eve. Rule 1 scans self._utxos for culprit=eve_pk,
        # finds none, produces 0 unknowns. Rule 2 also has nothing to add.
        # No tx_map is built; the call is O(number of UTXOs) for the scan alone.
        t0 = time.perf_counter()
        wallet.classify_coins_by_taint(chain, set())
        t_smart = time.perf_counter() - t0

        # Naive baseline: fresh wallet, all coins "unknown", builds full tx_map.
        naive = Wallet(alice_sk, alice_pk)
        naive.scan_for_coins(chain)
        t0 = time.perf_counter()
        naive.classify_coins_by_taint(chain, set())
        t_naive = time.perf_counter() - t0

        assert t_naive > t_smart * self.THRESHOLD, (
            f"Rule-1 no-op call ({t_smart:.4f}s) was not >{self.THRESHOLD}× faster than "
            f"fresh classify ({t_naive:.4f}s). Did Rule 1 skip traversal when no culprits match?"
        )

    def test_adding_address_skips_traversal_when_all_coins_tainted(self, keys):
        """
        WHAT: When every owned coin is already tainted, adding a new blocked
        address to the blocklist must leave zero coins unknown and skip the
        tx_map build entirely.

        WHY THIS MATTERS: Rule 2 of the diff logic says: when a new address
        is added to the blocklist, demote to "unknown" only the coins that are
        currently "untainted" — they might now have the new address somewhere
        in their ancestry. Coins that are already "tainted" are unaffected:
        they were tainted before and remain tainted regardless of the new
        addition. A naive implementation re-classifies every coin on every
        call and therefore wastes time re-traversing tainted coins even though
        their status cannot change.

        HOW THE TEST WORKS:
          1. Build a 2-block chain: a genesis that pays one coin to Eve, then
             a block where Eve forwards that coin to Bob. Bob therefore owns
             one coin whose ancestry passes through Eve (blocklisted).
             500 empty filler blocks are appended so the tx_map build over the
             full chain is expensive enough to measure.
          2. Call classify_coins_by_taint with {eve_pk}. Bob's one coin is
             found tainted (culprit=eve_pk) and its status is stored. There
             are no untainted coins in Bob's wallet at this point.
          3. Time a call that adds an unrelated address (one that never appears
             in any transaction) to the blocklist. Rule 2 scans self._utxos
             looking for "untainted" coins to demote. It finds none (Bob has
             no untainted coins), so zero coins become "unknown". With no
             unknowns, the implementation must skip the tx_map build entirely.
          4. Time a fresh wallet's first classify call on the same chain and
             the same blocklist (the naive baseline). It must parse all 502
             blocks to build the tx_map, then traverse Bob's coin.
          5. Assert the fresh-wallet call is at least 10× slower.

        NOTE: The 500 filler blocks have no outputs, so they add nothing to
        Bob's UTXO set. Their sole purpose is to make the tx_map build
        (which the naive wallet cannot avoid) take measurable time. The
        signature field on the Eve→Bob transaction is None — parse_transaction
        returns the transaction dict verbatim and neither scan_for_coins nor
        classify_coins_by_taint validates signatures, so this is safe.
        """
        _, eve_pk = keys["eve"]
        bob_sk, bob_pk = keys["bob"]
        unrelated_pk = keygen()[1]  # address that does not appear anywhere in the chain

        # Genesis: Eve receives one coin (no inputs → coinbase-style).
        genesis = {
            "prev_hash": None,
            "transaction": {"inputs": [], "outputs": [{"value": 1, "recipient": eve_pk}]},
        }
        g_txid = compute_txid(genesis["transaction"])

        # Block 1: Eve forwards her coin to Bob. The signature field is left as
        # None because the wallet's taint logic only follows prev_txid/prev_out_idx
        # pointers; it never calls verify() or inspects signature values.
        eve_to_bob = {
            "inputs": [{"prev_txid": g_txid, "prev_out_idx": 0, "signature": None}],
            "outputs": [{"value": 1, "recipient": bob_pk}],
        }
        chain = [genesis, {"prev_hash": compute_block_hash(genesis), "transaction": eve_to_bob}]

        # 500 empty filler blocks. These contain no outputs for Bob, but they
        # inflate the chain so that building the tx_map (one SHA-256 per block)
        # takes enough time to produce a clear speedup ratio.
        for _ in range(self.N_FILLER):
            chain.append({
                "prev_hash": compute_block_hash(chain[-1]),
                "transaction": {"inputs": [], "outputs": []},
            })

        # First classify: Bob's coin is traced back through the Eve→Bob tx to
        # Eve's genesis output. Eve is blocklisted → culprit=eve_pk, taint="tainted".
        # self._blocklist is now {eve_pk}. There are zero untainted coins.
        wallet = Wallet(bob_sk, bob_pk)
        wallet.scan_for_coins(chain)
        wallet.classify_coins_by_taint(chain, {eve_pk})

        # Timed call: add an unrelated address. Rule 1 (no removals) is skipped.
        # Rule 2 scans for "untainted" coins to demote — finds none.
        # Zero unknowns → tx_map is never built → O(1) work.
        t0 = time.perf_counter()
        wallet.classify_coins_by_taint(chain, {eve_pk, unrelated_pk})
        t_smart = time.perf_counter() - t0

        # Naive baseline: fresh wallet sees Bob's coin as "unknown", builds the
        # full 502-block tx_map, traverses the coin's ancestry, marks it tainted.
        naive = Wallet(bob_sk, bob_pk)
        naive.scan_for_coins(chain)
        t0 = time.perf_counter()
        naive.classify_coins_by_taint(chain, {eve_pk, unrelated_pk})
        t_naive = time.perf_counter() - t0

        assert t_naive > t_smart * self.THRESHOLD, (
            f"Rule-2 no-op call ({t_smart:.4f}s) was not >{self.THRESHOLD}× faster than "
            f"fresh classify ({t_naive:.4f}s). Did Rule 2 skip traversal when all coins are tainted?"
        )
