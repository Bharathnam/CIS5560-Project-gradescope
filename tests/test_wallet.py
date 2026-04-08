"""
tests/test_wallet.py — Unit and integration tests for wallet.py.

Tests are written against the student-facing API (wallet.py).
"""

import time

import pytest

from crypto_utils import keygen
from chain_utils import compute_txid, compute_block_hash

from wallet import Wallet
from transaction import Transaction
from miner import Miner
from models import Block, Blockchain, TransactionContents


# ===========================================================================
# Wallet.create / Wallet.save (wallet file format)
# ===========================================================================

class TestWalletCreate:
    def test_save_returns_dict(self):
        wf = Wallet.create().save("hunter2")
        assert isinstance(wf, dict)

    def test_required_fields_present(self):
        wf = Wallet.create().save("pass")
        for field in ("version", "kdf", "kdf_params", "salt", "nonce", "ciphertext"):
            assert field in wf, f"Missing field: {field}"

    def test_version_is_1(self):
        assert Wallet.create().save("x")["version"] == 1

    def test_kdf_is_scrypt(self):
        assert Wallet.create().save("x")["kdf"] == "scrypt"

    def test_kdf_params_correct(self):
        params = Wallet.create().save("x")["kdf_params"]
        assert params == {"n": 16384, "r": 8, "p": 1}

    def test_salt_is_hex_string(self):
        salt = Wallet.create().save("x")["salt"]
        assert isinstance(salt, str)
        bytes.fromhex(salt)  # raises if not valid hex

    def test_salt_is_16_bytes(self):
        salt = Wallet.create().save("x")["salt"]
        assert len(bytes.fromhex(salt)) == 16

    def test_nonce_is_12_bytes(self):
        nonce = Wallet.create().save("x")["nonce"]
        assert len(bytes.fromhex(nonce)) == 12

    def test_two_wallets_have_different_salts(self):
        wf1 = Wallet.create().save("same_pass")
        wf2 = Wallet.create().save("same_pass")
        assert wf1["salt"] != wf2["salt"]

    def test_two_wallets_have_different_keys(self):
        w1 = Wallet.create()
        w2 = Wallet.create()
        assert w1.get_public_key() != w2.get_public_key()


# ===========================================================================
# Wallet.load
# ===========================================================================

class TestWalletLoad:
    def test_load_correct_passphrase(self):
        wf = Wallet.create().save("correct")
        w = Wallet.load(wf, "correct")
        assert isinstance(w, Wallet)
        assert isinstance(w.get_secret_key(), str)
        assert isinstance(w.get_public_key(), str)

    def test_secret_key_hex_format(self):
        wf = Wallet.create().save("p")
        w = Wallet.load(wf, "p")
        sk_bytes = bytes.fromhex(w.get_secret_key())
        assert len(sk_bytes) == 32

    def test_public_key_hex_format(self):
        wf = Wallet.create().save("p")
        w = Wallet.load(wf, "p")
        pk_bytes = bytes.fromhex(w.get_public_key())
        assert len(pk_bytes) == 33

    def test_public_key_compressed_prefix(self):
        """Compressed secp256k1 public keys start with 02 or 03."""
        wf = Wallet.create().save("p")
        w = Wallet.load(wf, "p")
        prefix = w.get_public_key()[:2]
        assert prefix in ("02", "03")

    def test_wrong_passphrase_raises(self):
        wf = Wallet.create().save("correct")
        with pytest.raises(ValueError):
            Wallet.load(wf, "wrong")

    def test_round_trip_preserves_keys(self):
        w0 = Wallet.create()
        wf = w0.save("roundtrip")
        w1 = Wallet.load(wf, "roundtrip")
        w2 = Wallet.load(wf, "roundtrip")
        assert w1.get_secret_key() == w2.get_secret_key()
        assert w1.get_public_key() == w2.get_public_key()

    def test_empty_passphrase_works(self):
        wf = Wallet.create().save("")
        w = Wallet.load(wf, "")
        assert isinstance(w.get_public_key(), str)

    def test_unicode_passphrase_works(self):
        wf = Wallet.create().save("🔑passphrase")
        w = Wallet.load(wf, "🔑passphrase")
        assert isinstance(w.get_public_key(), str)


# ===========================================================================
# Wallet.save
# ===========================================================================

class TestWalletSave:
    def test_save_then_load(self):
        original = Wallet.create()
        saved_wf = original.save("newpass")
        recovered = Wallet.load(saved_wf, "newpass")
        assert recovered.get_secret_key() == original.get_secret_key()
        assert recovered.get_public_key() == original.get_public_key()

    def test_save_produces_fresh_salt(self):
        w = Wallet.create()
        wf1 = w.save("p")
        wf2 = w.save("p")
        assert wf1["salt"] != wf2["salt"]

    def test_save_wrong_passphrase_cant_open(self):
        w = Wallet.create()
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
        result = wallet.scan_for_coins(Blockchain([genesis_block]))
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
        result = wallet.scan_for_coins(Blockchain([genesis_block]))
        assert len(result) == 1
        utxo = result[0]
        for field in ("txid", "out_idx", "value", "recipient"):
            assert field in utxo, f"Missing field: {field}"

    def test_utxo_txid_correct(self, genesis_block, keys):
        alice_sk, alice_pk = keys["alice"]
        wallet = Wallet(alice_sk, alice_pk)
        result = wallet.scan_for_coins(Blockchain([genesis_block]))
        expected_txid = compute_txid(genesis_block.transaction)
        assert result[0]["txid"] == expected_txid

    def test_utxo_out_idx_correct(self, genesis_block, keys):
        """Alice's genesis coin is at index 0."""
        alice_sk, alice_pk = keys["alice"]
        wallet = Wallet(alice_sk, alice_pk)
        result = wallet.scan_for_coins(Blockchain([genesis_block]))
        assert result[0]["out_idx"] == 0

        bob_sk, bob_pk = keys["bob"]
        wallet_bob = Wallet(bob_sk, bob_pk)
        result_bob = wallet_bob.scan_for_coins(Blockchain([genesis_block]))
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
        tainted_keys = {(u["txid"], u["out_idx"]) for u in result["tainted"]}
        assert all((u["txid"], u["out_idx"]) in tainted_keys for u in owned)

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
        other_genesis = Block(
            prev_hash=None,
            transaction=TransactionContents.from_dict({"inputs": [], "outputs": []}),
        )
        other_chain = Blockchain([other_genesis])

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
    cost of a full chain traversal measurable, then checks that the
    incremental wallet does far less work than a fresh wallet that must
    classify from scratch.

    The common pattern: once all coins have been classified and the
    blocklist change does not require re-examining any coin, the
    implementation must avoid redundant chain traversal. The three
    tests exercise three such cases:
      1. Idempotent call  — same blocklist as last time.
      2. Removed address  — the removed address was never relevant to any owned coin.
      3. Added address    — a new address is added, but all coins are already tainted.
    """

    N_FILLER = 500
    THRESHOLD = 10

    def test_idempotent_call_skips_chain_traversal(self, keys):
        """
        WHAT: A second classify_coins_by_taint call with the same blocklist
        must be dramatically faster than the first call on the same chain.

        WHY THIS MATTERS: A naive implementation re-classifies every coin
        on every call by iterating the full chain and traversing each coin's
        ancestry. An efficient implementation caches classification results
        between calls. After the first call, every coin is already classified,
        and a call with an unchanged blocklist requires no chain traversal at all.

        HOW THE TEST WORKS:
          1. Build a 500-block chain where each block is a coinbase transaction
             paying Alice one coin. All 500 coins have no tainted ancestry, so
             the first classify call (with an empty blocklist) classifies every
             coin as untainted and caches the result.
          2. Time a second call with the same (empty) blocklist. A correct
             implementation detects no change in the blocklist and does O(1)
             work regardless of chain length.
          3. Time a fresh wallet performing its first classify call on the same
             chain. This is the "naive" baseline: it must traverse all 500 blocks
             and each coin's ancestry.
          4. Assert the fresh-wallet call is at least 10× slower, proving the
             incremental wallet skipped traversal entirely.
        """
        alice_sk, alice_pk = keys["alice"]

        # 500 coinbase blocks, each paying Alice one coin.
        genesis = Block(prev_hash=None, transaction=TransactionContents.from_dict({"inputs": [], "outputs": []}))
        chain = Blockchain([genesis])
        for _ in range(self.N_FILLER):
            chain.append(Block(
                prev_hash=compute_block_hash(chain[-1]),
                transaction=TransactionContents.from_dict({"inputs": [], "outputs": [{"value": 1, "recipient": alice_pk}]}),
            ))

        # First call: classifies all 500 coins and caches the results.
        wallet = Wallet(alice_sk, alice_pk)
        wallet.scan_for_coins(chain)
        wallet.classify_coins_by_taint(chain, set())

        # Second call (timed): blocklist unchanged — a correct implementation
        # detects no work to do and returns without traversing the chain.
        t0 = time.perf_counter()
        wallet.classify_coins_by_taint(chain, set())
        t_smart = time.perf_counter() - t0

        # Naive baseline (timed): fresh wallet with no cached state,
        # must traverse the full 500-block chain from scratch.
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
        WHAT: Removing a blocked address that was never relevant to any owned
        coin must require no re-examination and skip chain traversal entirely.

        WHY THIS MATTERS: When a blocked address is removed, only coins whose
        taint traced back to that specific address need re-examination. If no
        owned coin was ever affected by the removed address, no coin needs
        re-examination and no chain traversal is required. A naive implementation
        re-classifies every coin on every call regardless.

        HOW THE TEST WORKS:
          1. Build the same 500-block coinbase chain used in Test 1, all
             paying Alice. Alice's coins trace back to coinbase outputs with
             no intermediate transactions, so no coin's ancestry ever passes
             through Eve.
          2. Call classify_coins_by_taint with {eve_pk}. Because no coin
             was paid to Eve at any point in its ancestry, every coin is
             classified as untainted. Eve appears in the blocklist but is
             irrelevant to Alice's coin graph.
          3. Time a call with an empty blocklist (removing Eve). Because no
             owned coin was tainted by Eve, removing her from the blocklist
             requires no re-examination. A correct implementation must skip
             chain traversal entirely.
          4. Time a fresh wallet's first classify call (the naive baseline),
             which must traverse the 500-block chain from scratch.
          5. Assert the fresh-wallet call is at least 10× slower.

        NOTE: This test differs from the idempotent test in that the blocklist
        *does* change (Eve is removed). The efficiency gain comes from the
        implementation correctly determining that no coin needs re-examination,
        rather than blindly re-classifying all coins.
        """
        alice_sk, alice_pk = keys["alice"]
        eve_pk = keys["eve"][1]

        # 500 coinbase blocks paying Alice. No transaction ever pays Eve,
        # so no coin's ancestry ever passes through Eve.
        genesis = Block(prev_hash=None, transaction=TransactionContents.from_dict({"inputs": [], "outputs": []}))
        chain = Blockchain([genesis])
        for _ in range(self.N_FILLER):
            chain.append(Block(
                prev_hash=compute_block_hash(chain[-1]),
                transaction=TransactionContents.from_dict({"inputs": [], "outputs": [{"value": 1, "recipient": alice_pk}]}),
            ))

        # First classify: Eve is on the blocklist but irrelevant to Alice's coins.
        # Every coin is traversed, found untainted, and the result is cached.
        wallet = Wallet(alice_sk, alice_pk)
        wallet.scan_for_coins(chain)
        wallet.classify_coins_by_taint(chain, {eve_pk})

        # Timed call: remove Eve. No owned coin was tainted by Eve, so no
        # coin needs re-examination and the chain need not be traversed.
        t0 = time.perf_counter()
        wallet.classify_coins_by_taint(chain, set())
        t_smart = time.perf_counter() - t0

        # Naive baseline: fresh wallet with no cached state, traverses the full chain.
        naive = Wallet(alice_sk, alice_pk)
        naive.scan_for_coins(chain)
        t0 = time.perf_counter()
        naive.classify_coins_by_taint(chain, set())
        t_naive = time.perf_counter() - t0

        assert t_naive > t_smart * self.THRESHOLD, (
            f"Removing irrelevant address ({t_smart:.4f}s) was not >{self.THRESHOLD}× faster than "
            f"fresh classify ({t_naive:.4f}s). Did you skip traversal when no coin needs re-examination?"
        )

    def test_adding_address_skips_traversal_when_all_coins_tainted(self, keys):
        """
        WHAT: When every owned coin is already tainted, adding a new blocked
        address to the blocklist must require no re-examination and skip
        chain traversal entirely.

        WHY THIS MATTERS: When a new address is added to the blocklist, only
        coins that are currently untainted need re-examination — they might now
        have the new address in their ancestry. Coins that are already tainted
        are unaffected: their status cannot change by adding more blocked
        addresses. A naive implementation re-classifies every coin on every
        call and wastes time re-traversing already-tainted coins.

        HOW THE TEST WORKS:
          1. Build a 2-block chain: a genesis that pays one coin to Eve, then
             a block where Eve forwards that coin to Bob. Bob therefore owns
             one coin whose ancestry passes through Eve (blocklisted).
             500 empty filler blocks are appended so the cost of a full chain
             traversal is large enough to measure.
          2. Call classify_coins_by_taint with {eve_pk}. Bob's one coin is
             found tainted and its result is cached. There are no untainted
             coins in Bob's wallet.
          3. Time a call that adds an unrelated address (one that never appears
             in any transaction) to the blocklist. Since Bob has no untainted
             coins, no coin needs re-examination and the chain need not be
             traversed.
          4. Time a fresh wallet's first classify call on the same chain and
             blocklist (the naive baseline). It must traverse all 502 blocks
             and Bob's coin's ancestry.
          5. Assert the fresh-wallet call is at least 10× slower.

        NOTE: The 500 filler blocks have no outputs, so they add nothing to
        Bob's UTXO set. Their sole purpose is to make a full chain traversal
        take measurable time. The Eve→Bob transaction is unsigned — neither
        scan_for_coins nor classify_coins_by_taint validates signatures, so
        this is safe.
        """
        _, eve_pk = keys["eve"]
        bob_sk, bob_pk = keys["bob"]
        unrelated_pk = keygen()[1]  # address that does not appear anywhere in the chain

        # Genesis: Eve receives one coin (no inputs → coinbase-style).
        genesis_tx = TransactionContents.from_dict({"inputs": [], "outputs": [{"value": 1, "recipient": eve_pk}]})
        genesis = Block(prev_hash=None, transaction=genesis_tx)
        g_txid = compute_txid(genesis_tx)

        # Block 1: Eve forwards her coin to Bob. No signing is needed here because
        # the wallet's taint logic only follows prev_txid/prev_out_idx pointers;
        # it never validates signatures.
        eve_to_bob_tx = TransactionContents.from_dict({
            "inputs": [{"prev_txid": g_txid, "prev_out_idx": 0}],
            "outputs": [{"value": 1, "recipient": bob_pk}],
        })
        chain = Blockchain([genesis, Block(prev_hash=compute_block_hash(genesis), transaction=eve_to_bob_tx)])

        # 500 empty filler blocks. These contain no outputs for Bob, but they
        # inflate the chain so that a full traversal takes enough time
        # to produce a clear speedup ratio.
        for _ in range(self.N_FILLER):
            chain.append(Block(
                prev_hash=compute_block_hash(chain[-1]),
                transaction=TransactionContents.from_dict({"inputs": [], "outputs": []}),
            ))


        # First classify: Bob's coin is traced back through the Eve→Bob tx to
        # Eve's genesis output. Eve is blocklisted, so Bob's coin is tainted.
        # There are zero untainted coins in Bob's wallet.
        wallet = Wallet(bob_sk, bob_pk)
        wallet.scan_for_coins(chain)
        wallet.classify_coins_by_taint(chain, {eve_pk})

        # Timed call: add an unrelated address. Bob has no untainted coins,
        # so no coin needs re-examination and the chain need not be traversed.
        t0 = time.perf_counter()
        wallet.classify_coins_by_taint(chain, {eve_pk, unrelated_pk})
        t_smart = time.perf_counter() - t0

        # Naive baseline: fresh wallet with no cached state, traverses the
        # full 502-block chain and Bob's coin's ancestry from scratch.
        naive = Wallet(bob_sk, bob_pk)
        naive.scan_for_coins(chain)
        t0 = time.perf_counter()
        naive.classify_coins_by_taint(chain, {eve_pk, unrelated_pk})
        t_naive = time.perf_counter() - t0

        assert t_naive > t_smart * self.THRESHOLD, (
            f"Adding irrelevant address ({t_smart:.4f}s) was not >{self.THRESHOLD}× faster than "
            f"fresh classify ({t_naive:.4f}s). Did you skip traversal when all coins are already tainted?"
        )


# ===========================================================================
# Wallet.create_transaction
# ===========================================================================

class TestWalletCreateTransaction:
    """
    Wallet.create_transaction(recipients, values) builds and authorizes a
    transaction spending this wallet's UTXOs.

    Pre-condition for all tests: wallet.scan_for_coins has already been called
    so the wallet knows its UTXO set.

    The method must:
      - select enough owned UTXOs to cover sum(values)
      - add a change output to the wallet when inputs > outputs
      - omit any change output when inputs == outputs exactly
      - conserve value (sum inputs == sum outputs)
      - produce a transaction that passes check_authorization
      - raise ValueError when the available balance is insufficient
    """

    # ── Helpers ──────────────────────────────────────────────────────────────

    @staticmethod
    def _funded_wallet(value: int = 100):
        """
        Create a wallet that owns one UTXO worth `value` coins and return
        (wallet, chain).  scan_for_coins has already been called.
        """
        sk, pk = keygen()
        genesis_tx = TransactionContents.from_dict({
            "inputs":  [],
            "outputs": [{"value": value, "recipient": pk}],
        })
        genesis = Block(prev_hash=None, transaction=genesis_tx)
        chain = Blockchain([genesis])
        wallet = Wallet(sk, pk)
        wallet.scan_for_coins(chain)
        return wallet, chain

    @staticmethod
    def _multi_utxo_wallet(values: list[int]):
        """
        Create a wallet that owns one UTXO per entry in `values` (all coinbase
        outputs in separate blocks) and return (wallet, chain).
        """
        sk, pk = keygen()
        genesis_tx = TransactionContents.from_dict({
            "inputs":  [],
            "outputs": [{"value": values[0], "recipient": pk}],
        })
        genesis = Block(prev_hash=None, transaction=genesis_tx)
        chain = Blockchain([genesis])
        for v in values[1:]:
            tx = TransactionContents.from_dict({
                "inputs":  [],
                "outputs": [{"value": v, "recipient": pk}],
            })
            chain.append(Block(
                prev_hash=compute_block_hash(chain[-1]),
                transaction=tx,
            ))
        wallet = Wallet(sk, pk)
        wallet.scan_for_coins(chain)
        return wallet, chain

    # ── Return type ──────────────────────────────────────────────────────────

    def test_returns_transaction_instance(self):
        wallet, _ = self._funded_wallet(100)
        recipient_pk = keygen()[1]
        result = wallet.create_transaction([recipient_pk], [100])
        assert isinstance(result, Transaction)

    def test_transaction_field_is_transaction_contents(self):
        wallet, _ = self._funded_wallet(100)
        recipient_pk = keygen()[1]
        tx = wallet.create_transaction([recipient_pk], [50])
        assert isinstance(tx.transaction, TransactionContents)

    # ── Single recipient ─────────────────────────────────────────────────────

    def test_single_recipient_receives_correct_value(self):
        wallet, _ = self._funded_wallet(100)
        recipient_pk = keygen()[1]
        tx = wallet.create_transaction([recipient_pk], [70])
        out_map = {o.recipient: o.value for o in tx.transaction.outputs}
        assert out_map.get(recipient_pk) == 70

    def test_single_recipient_exact_spend_no_change(self):
        """Exact spend: no output should be paid back to the wallet."""
        wallet, _ = self._funded_wallet(100)
        recipient_pk = keygen()[1]
        tx = wallet.create_transaction([recipient_pk], [100])
        change = [o for o in tx.transaction.outputs if o.recipient == wallet.get_public_key()]
        assert change == []

    def test_single_recipient_change_returned_to_wallet(self):
        wallet, _ = self._funded_wallet(100)
        recipient_pk = keygen()[1]
        tx = wallet.create_transaction([recipient_pk], [60])
        change = [o for o in tx.transaction.outputs if o.recipient == wallet.get_public_key()]
        assert len(change) == 1
        assert change[0].value == 40

    # ── Multiple recipients ──────────────────────────────────────────────────

    def test_multiple_recipients_all_receive_correct_values(self):
        wallet, _ = self._funded_wallet(100)
        bob_pk   = keygen()[1]
        carol_pk = keygen()[1]
        tx = wallet.create_transaction([bob_pk, carol_pk], [30, 40])
        out_map = {o.recipient: o.value for o in tx.transaction.outputs}
        assert out_map.get(bob_pk)   == 30
        assert out_map.get(carol_pk) == 40

    def test_multiple_recipients_exact_spend_no_change(self):
        wallet, _ = self._funded_wallet(100)
        bob_pk   = keygen()[1]
        carol_pk = keygen()[1]
        tx = wallet.create_transaction([bob_pk, carol_pk], [60, 40])
        change = [o for o in tx.transaction.outputs if o.recipient == wallet.get_public_key()]
        assert change == []

    def test_multiple_recipients_change_correct(self):
        wallet, _ = self._funded_wallet(100)
        bob_pk   = keygen()[1]
        carol_pk = keygen()[1]
        tx = wallet.create_transaction([bob_pk, carol_pk], [25, 25])
        change = [o for o in tx.transaction.outputs if o.recipient == wallet.get_public_key()]
        assert len(change) == 1
        assert change[0].value == 50

    # ── Value conservation ───────────────────────────────────────────────────

    def test_value_conserved_with_change(self):
        """sum(outputs) must equal sum(inputs) when change is produced."""
        wallet, chain = self._funded_wallet(100)
        recipient_pk = keygen()[1]
        tx = wallet.create_transaction([recipient_pk], [60])
        # Build a txid→outputs lookup for the chain to resolve input values.
        utxo_map = {}
        for block in chain:
            txid = compute_txid(block.transaction)
            for i, out in enumerate(block.transaction.outputs):
                utxo_map[(txid, i)] = out.value
        input_total  = sum(utxo_map[(inp.prev_txid, inp.prev_out_idx)] for inp in tx.transaction.inputs)
        output_total = sum(o.value for o in tx.transaction.outputs)
        assert input_total == output_total

    def test_value_conserved_exact_spend(self):
        """sum(outputs) must equal sum(inputs) when there is no change."""
        wallet, chain = self._funded_wallet(100)
        recipient_pk = keygen()[1]
        tx = wallet.create_transaction([recipient_pk], [100])
        utxo_map = {}
        for block in chain:
            txid = compute_txid(block.transaction)
            for i, out in enumerate(block.transaction.outputs):
                utxo_map[(txid, i)] = out.value
        input_total  = sum(utxo_map[(inp.prev_txid, inp.prev_out_idx)] for inp in tx.transaction.inputs)
        output_total = sum(o.value for o in tx.transaction.outputs)
        assert input_total == output_total

    def test_value_conserved_multi_utxo(self):
        """Value conservation must hold when multiple UTXOs are consumed."""
        # Use distinct values so each block produces a unique txid.
        wallet, chain = self._multi_utxo_wallet([30, 40, 35])
        recipient_pk = keygen()[1]
        tx = wallet.create_transaction([recipient_pk], [90])
        utxo_map = {}
        for block in chain:
            txid = compute_txid(block.transaction)
            for i, out in enumerate(block.transaction.outputs):
                utxo_map[(txid, i)] = out.value
        input_total  = sum(utxo_map[(inp.prev_txid, inp.prev_out_idx)] for inp in tx.transaction.inputs)
        output_total = sum(o.value for o in tx.transaction.outputs)
        assert input_total == output_total

    # ── Authorization ────────────────────────────────────────────────────────

    def test_transaction_is_authorized(self):
        """check_authorization must return True for the wallet's own inputs."""
        wallet, _ = self._funded_wallet(100)
        recipient_pk = keygen()[1]
        tx = wallet.create_transaction([recipient_pk], [100])
        owners = [wallet.get_public_key()] * len(tx.transaction.inputs)
        assert tx.check_authorization(owners) is True

    def test_miner_accepts_created_transaction(self):
        """A miner with the matching UTXO set must accept the created transaction."""
        wallet, chain = self._funded_wallet(100)
        recipient_pk = keygen()[1]
        tx = wallet.create_transaction([recipient_pk], [60])
        miner = Miner(chain[0])
        miner.validate_transaction(tx, set())  # must not raise

    def test_miner_accepts_exact_spend(self):
        wallet, chain = self._funded_wallet(100)
        recipient_pk = keygen()[1]
        tx = wallet.create_transaction([recipient_pk], [100])
        miner = Miner(chain[0])
        miner.validate_transaction(tx, set())  # must not raise

    # ── Insufficient funds ───────────────────────────────────────────────────

    def test_insufficient_funds_raises_value_error(self):
        wallet, _ = self._funded_wallet(50)
        recipient_pk = keygen()[1]
        with pytest.raises(ValueError):
            wallet.create_transaction([recipient_pk], [51])

    def test_zero_balance_raises_value_error(self):
        """A wallet with no UTXOs must always raise ValueError."""
        sk, pk = keygen()
        genesis = Block(
            prev_hash=None,
            transaction=TransactionContents.from_dict({"inputs": [], "outputs": []}),
        )
        wallet = Wallet(sk, pk)
        wallet.scan_for_coins(Blockchain([genesis]))
        recipient_pk = keygen()[1]
        with pytest.raises(ValueError):
            wallet.create_transaction([recipient_pk], [1])

    def test_exact_balance_does_not_raise(self):
        """Spending exactly the available balance must not raise."""
        wallet, _ = self._funded_wallet(77)
        recipient_pk = keygen()[1]
        tx = wallet.create_transaction([recipient_pk], [77])
        assert isinstance(tx, Transaction)

    def test_one_over_balance_raises(self):
        """Requesting one coin more than available must raise ValueError."""
        wallet, _ = self._funded_wallet(77)
        recipient_pk = keygen()[1]
        with pytest.raises(ValueError):
            wallet.create_transaction([recipient_pk], [78])
