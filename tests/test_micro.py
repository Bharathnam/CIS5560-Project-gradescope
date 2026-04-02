"""
tests/test_micro.py — Micro test suite for student self-checking.

Run with:
    pytest tests/test_micro.py -v

These tests cover the core happy paths and a small number of error cases for
Wallet and Miner. They are intentionally simple: no timing measurements, no
edge-case chains, no hidden fixtures. Each test is fully self-contained so you
can read exactly what is being built and what is being asserted.

Passing every test here does not guarantee a full grade — the complete grading
suite is larger and tests more scenarios — but failing any test here means
something fundamental is broken.

How this file is structured
───────────────────────────
  SECTION 1 — Shared helpers (build a tiny chain, sign a transaction)
  SECTION 2 — Wallet: create / save / load
  SECTION 3 — Wallet: scan_for_coins
  SECTION 4 — Wallet: classify_coins_by_taint
  SECTION 5 — Miner: construction and UTXO initialisation
  SECTION 6 — Miner: validate_transaction
  SECTION 7 — Miner: append_block
"""

import pytest

# ── Change these imports to point at YOUR submission files ────────────────────
from wallet import Wallet
from miner  import Miner
# ─────────────────────────────────────────────────────────────────────────────

from crypto_utils import keygen, sign
from chain_utils  import (
    compute_txid,
    compute_block_hash,
    compute_signing_bytes,
)


# =============================================================================
# SECTION 1 — Shared helpers
# =============================================================================

def _make_signed_tx(inputs_info, outputs):
    """
    Build a transaction and sign each input.

    inputs_info: list of (prev_txid: str, prev_out_idx: int, secret_key: str)
    outputs:     list of {"value": int, "recipient": pk_hex}

    Returns a fully-signed transaction dict.
    """
    tx = {
        "inputs": [
            {"prev_txid": txid, "prev_out_idx": idx, "signature": None}
            for txid, idx, _ in inputs_info
        ],
        "outputs": outputs,
    }
    signing_bytes = compute_signing_bytes(tx)
    for i, (_, _, sk) in enumerate(inputs_info):
        tx["inputs"][i]["signature"] = sign(sk, signing_bytes)
    return tx


def _make_genesis(outputs):
    """
    Build a genesis block (prev_hash=None, no inputs) with the given outputs.

    outputs: list of {"value": int, "recipient": pk_hex}
    """
    tx = {"inputs": [], "outputs": outputs}
    return {"prev_hash": None, "transaction": tx}


def _append_block(chain, tx):
    """Append a new block to chain and return the updated chain."""
    prev_hash = compute_block_hash(chain[-1])
    chain.append({"prev_hash": prev_hash, "transaction": tx})
    return chain


# =============================================================================
# SECTION 2 — Wallet: create / save / load
# =============================================================================

class TestWalletCreateSaveLoad:
    """
    Wallet.create(passphrase) returns a new Wallet with a freshly generated
    secp256k1 keypair.  Wallet.save(passphrase) encrypts the keys and returns
    a dict; Wallet.load(wallet_file, passphrase) decrypts it and reconstructs
    the Wallet.
    """

    def test_create_returns_wallet_instance(self):
        """Wallet.create must return a Wallet object."""
        w = Wallet.create("hunter2")
        assert isinstance(w, Wallet)

    def test_wallet_exposes_public_key_method(self):
        """A new wallet must expose get_public_key()."""
        w = Wallet.create("pass")
        assert callable(getattr(w, "get_public_key", None))

    def test_public_key_is_33_bytes_hex(self):
        """
        secp256k1 compressed public keys are 33 bytes long and are stored as
        lowercase hex strings (66 hex characters).
        """
        w = Wallet.create("pass")
        pk_bytes = bytes.fromhex(w.get_public_key())  # raises if not valid hex
        assert len(pk_bytes) == 33

    def test_two_wallets_have_different_keys(self):
        """Each Wallet.create call must generate a fresh, independent keypair."""
        w1 = Wallet.create("p")
        w2 = Wallet.create("p")
        assert w1.get_public_key() != w2.get_public_key()

    def test_save_returns_dict_with_required_fields(self):
        """
        Wallet.save must return a dict containing at least:
            version, kdf, kdf_params, salt, nonce, ciphertext
        """
        wf = Wallet.create("pass").save("pass")
        assert isinstance(wf, dict)
        for field in ("version", "kdf", "kdf_params", "salt", "nonce", "ciphertext"):
            assert field in wf, f"Wallet file is missing required field: '{field}'"

    def test_save_uses_scrypt_kdf(self):
        """The wallet file format specifies scrypt as the key-derivation function."""
        wf = Wallet.create("pass").save("pass")
        assert wf["kdf"] == "scrypt"
        assert wf["kdf_params"] == {"n": 16384, "r": 8, "p": 1}

    def test_load_correct_passphrase_returns_wallet(self):
        """Loading with the correct passphrase must reconstruct a Wallet."""
        wf = Wallet.create("correct").save("correct")
        w = Wallet.load(wf, "correct")
        assert isinstance(w, Wallet)
        assert isinstance(w.get_secret_key(), str)
        assert isinstance(w.get_public_key(), str)

    def test_load_wrong_passphrase_raises(self):
        """Loading with the wrong passphrase must raise ValueError."""
        wf = Wallet.create("correct").save("correct")
        with pytest.raises(ValueError):
            Wallet.load(wf, "wrong")

    def test_round_trip_preserves_keys(self):
        """
        A full save → load cycle must produce a wallet with the same keys as
        the original.  Calling load twice on the same file must yield identical
        keys both times.
        """
        original = Wallet.create("roundtrip")
        wf = original.save("roundtrip")
        recovered1 = Wallet.load(wf, "roundtrip")
        recovered2 = Wallet.load(wf, "roundtrip")
        assert recovered1.get_secret_key() == original.get_secret_key()
        assert recovered1.get_public_key() == original.get_public_key()
        assert recovered2.get_secret_key() == original.get_secret_key()

    def test_save_produces_fresh_salt_each_call(self):
        """
        Each save call must generate a fresh random salt so that two saves of
        the same wallet (with the same passphrase) produce different ciphertexts.
        """
        w = Wallet.create("p")
        wf1 = w.save("p")
        wf2 = w.save("p")
        assert wf1["salt"] != wf2["salt"]


# =============================================================================
# SECTION 3 — Wallet: scan_for_coins
# =============================================================================

class TestWalletScanForCoins:
    """
    Wallet.scan_for_coins(chain) scans the blockchain and returns the list of
    UTXOs (unspent transaction outputs) owned by this wallet.

    Required UTXO fields: txid, out_idx, value, recipient.

    The wallet must also support incremental scanning: if scan_for_coins is
    called a second time on a longer chain, it must process only the new blocks
    (not rescan the whole chain from genesis).  get_head() records the hash of
    the last processed block.
    """

    def test_returns_list(self):
        """scan_for_coins must return a list."""
        alice_sk, alice_pk = keygen()
        genesis = _make_genesis([{"value": 100, "recipient": alice_pk}])
        wallet = Wallet(alice_sk, alice_pk)
        result = wallet.scan_for_coins([genesis])
        assert isinstance(result, list)

    def test_finds_coin_paid_to_wallet(self):
        """A single coinbase output paid to this wallet must be returned."""
        alice_sk, alice_pk = keygen()
        genesis = _make_genesis([{"value": 100, "recipient": alice_pk}])
        wallet = Wallet(alice_sk, alice_pk)
        result = wallet.scan_for_coins([genesis])
        assert len(result) == 1
        assert result[0]["value"] == 100
        assert result[0]["recipient"] == alice_pk

    def test_utxo_has_required_fields(self):
        """Every returned UTXO dict must contain txid, out_idx, value, recipient."""
        alice_sk, alice_pk = keygen()
        genesis = _make_genesis([{"value": 50, "recipient": alice_pk}])
        wallet = Wallet(alice_sk, alice_pk)
        result = wallet.scan_for_coins([genesis])
        assert len(result) == 1
        for field in ("txid", "out_idx", "value", "recipient"):
            assert field in result[0], f"UTXO is missing required field: '{field}'"

    def test_utxo_txid_and_out_idx_are_correct(self):
        """
        The txid in the UTXO must match compute_txid of the transaction that
        produced it.  out_idx must match the position of this output in that
        transaction's outputs list.
        """
        alice_sk, alice_pk = keygen()
        bob_sk, bob_pk = keygen()
        # Two outputs: Alice at 0, Bob at 1.
        genesis = _make_genesis([
            {"value": 100, "recipient": alice_pk},
            {"value": 50,  "recipient": bob_pk},
        ])
        expected_txid = compute_txid(genesis["transaction"])

        wallet_alice = Wallet(alice_sk, alice_pk)
        alice_utxos = wallet_alice.scan_for_coins([genesis])
        assert alice_utxos[0]["txid"]    == expected_txid
        assert alice_utxos[0]["out_idx"] == 0

        wallet_bob = Wallet(bob_sk, bob_pk)
        bob_utxos = wallet_bob.scan_for_coins([genesis])
        assert bob_utxos[0]["txid"]    == expected_txid
        assert bob_utxos[0]["out_idx"] == 1

    def test_no_coins_found_for_unrelated_key(self):
        """A wallet whose key does not appear in the chain must return an empty list."""
        alice_sk, alice_pk = keygen()
        stranger_sk, stranger_pk = keygen()
        genesis = _make_genesis([{"value": 100, "recipient": alice_pk}])

        wallet = Wallet(stranger_sk, stranger_pk)
        assert wallet.scan_for_coins([genesis]) == []

    def test_spent_coin_not_returned(self):
        """
        Once a coin is consumed by a transaction, it must no longer appear in
        the UTXO list.

        Chain built here:
            genesis:  Alice ← 100
            block 1:  Alice(100) → Bob(100)    [Alice's coin is spent]
        """
        alice_sk, alice_pk = keygen()
        bob_sk,   bob_pk   = keygen()

        genesis = _make_genesis([{"value": 100, "recipient": alice_pk}])
        g_txid  = compute_txid(genesis["transaction"])

        tx = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        chain = [genesis]
        _append_block(chain, tx)

        # Alice spent her coin; she should have nothing.
        wallet_alice = Wallet(alice_sk, alice_pk)
        assert wallet_alice.scan_for_coins(chain) == []

        # Bob received the coin; he should see exactly one UTXO.
        wallet_bob = Wallet(bob_sk, bob_pk)
        result = wallet_bob.scan_for_coins(chain)
        assert len(result) == 1
        assert result[0]["value"] == 100

    def test_head_is_none_before_scan(self):
        """A wallet constructed with no head argument must report get_head()=None."""
        sk, pk = keygen()
        wallet = Wallet(sk, pk)
        assert wallet.get_head() is None

    def test_head_updated_after_scan(self):
        """After scan_for_coins, get_head() must equal hash(chain[-1])."""
        alice_sk, alice_pk = keygen()
        genesis = _make_genesis([{"value": 10, "recipient": alice_pk}])
        wallet = Wallet(alice_sk, alice_pk)
        wallet.scan_for_coins([genesis])
        assert wallet.get_head() == compute_block_hash(genesis)

    def test_incremental_scan_gives_same_result_as_full_scan(self):
        """
        Scanning blocks 0-2 and then continuing to block 4 must yield the
        same UTXOs as a single scan over all 5 blocks.

        Chain:
            genesis:  Alice ← 100, Bob ← 50
            block 1:  Alice(100) → Carol(40), Alice(60)
            block 2:  Bob(50)    → Carol(30), Bob(20)
            block 3:  Alice(60)  → Carol(60)   [Alice fully spent]
        """
        alice_sk, alice_pk = keygen()
        bob_sk,   bob_pk   = keygen()
        carol_sk, carol_pk = keygen()

        genesis = _make_genesis([
            {"value": 100, "recipient": alice_pk},
            {"value": 50,  "recipient": bob_pk},
        ])
        g_txid = compute_txid(genesis["transaction"])
        chain  = [genesis]

        tx1 = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 40, "recipient": carol_pk}, {"value": 60, "recipient": alice_pk}],
        )
        _append_block(chain, tx1)
        tx1_id = compute_txid(tx1)

        tx2 = _make_signed_tx(
            [(g_txid, 1, bob_sk)],
            [{"value": 30, "recipient": carol_pk}, {"value": 20, "recipient": bob_pk}],
        )
        _append_block(chain, tx2)

        tx3 = _make_signed_tx(
            [(tx1_id, 1, alice_sk)],
            [{"value": 60, "recipient": carol_pk}],
        )
        _append_block(chain, tx3)

        # Full scan.
        w_full = Wallet(carol_sk, carol_pk)
        full_result = w_full.scan_for_coins(chain)

        # Incremental scan: first half, then the rest.
        w_inc = Wallet(carol_sk, carol_pk)
        w_inc.scan_for_coins(chain[:2])         # blocks 0-1
        inc_result = w_inc.scan_for_coins(chain) # extends to blocks 2-3

        full_txids = sorted(u["txid"] for u in full_result)
        inc_txids  = sorted(u["txid"] for u in inc_result)
        assert full_txids == inc_txids, (
            "Incremental scan yielded different UTXOs than a full scan."
        )


# =============================================================================
# SECTION 4 — Wallet: classify_coins_by_taint
# =============================================================================

class TestWalletClassifyByTaint:
    """
    Wallet.classify_coins_by_taint(chain, blocklist) classifies each UTXO
    owned by this wallet as tainted or untainted.

    A coin is TAINTED if any output anywhere in its ancestry (following inputs
    back to genesis) was ever paid to an address in blocklist.

    The method must return:
        {"tainted": [<utxo>, ...], "untainted": [<utxo>, ...]}

    Call scan_for_coins before classify_coins_by_taint so the wallet knows
    which UTXOs it owns.
    """

    def _build_aml_chain(self):
        """
        Build a small chain with one tainted path and one clean path.

            genesis:  Alice ← 100, Eve(blocklisted) ← 50
            block 1:  Eve(50)   → Carol(50)              [taint starts here]
            block 2:  Alice(100)→ Bob(100)                [clean path]

        After this chain:
            Carol owns 50 (tainted: came from Eve)
            Bob   owns 100 (untainted: came from Alice)

        Returns (chain, alice_sk, alice_pk, bob_sk, bob_pk,
                 carol_sk, carol_pk, eve_pk, blocklist_set)
        """
        alice_sk, alice_pk = keygen()
        bob_sk,   bob_pk   = keygen()
        carol_sk, carol_pk = keygen()
        eve_sk,   eve_pk   = keygen()

        genesis = _make_genesis([
            {"value": 100, "recipient": alice_pk},
            {"value": 50,  "recipient": eve_pk},
        ])
        g_txid = compute_txid(genesis["transaction"])
        chain  = [genesis]

        # Block 1: Eve → Carol (tainted transfer)
        tx1 = _make_signed_tx(
            [(g_txid, 1, eve_sk)],
            [{"value": 50, "recipient": carol_pk}],
        )
        _append_block(chain, tx1)

        # Block 2: Alice → Bob (clean transfer)
        tx2 = _make_signed_tx(
            [(g_txid, 0, alice_sk)],
            [{"value": 100, "recipient": bob_pk}],
        )
        _append_block(chain, tx2)

        blocklist = {eve_pk}
        return (chain, alice_sk, alice_pk, bob_sk, bob_pk,
                carol_sk, carol_pk, eve_pk, blocklist)

    # ── Basic structure ──────────────────────────────────────────────────────

    def test_returns_tainted_and_untainted_keys(self):
        """classify_coins_by_taint must return a dict with 'tainted' and 'untainted' keys."""
        alice_sk, alice_pk = keygen()
        genesis = _make_genesis([{"value": 10, "recipient": alice_pk}])
        wallet = Wallet(alice_sk, alice_pk)
        wallet.scan_for_coins([genesis])
        result = wallet.classify_coins_by_taint([genesis], set())
        assert "tainted"   in result
        assert "untainted" in result

    def test_empty_blocklist_means_no_taint(self):
        """With an empty blocklist, every owned coin must be classified as untainted."""
        alice_sk, alice_pk = keygen()
        genesis = _make_genesis([{"value": 10, "recipient": alice_pk}])
        wallet = Wallet(alice_sk, alice_pk)
        wallet.scan_for_coins([genesis])
        result = wallet.classify_coins_by_taint([genesis], set())
        assert result["tainted"] == []
        assert len(result["untainted"]) == 1

    def test_all_coins_classified(self):
        """Every UTXO returned by scan_for_coins must appear in exactly one list."""
        chain, _, _, bob_sk, bob_pk, carol_sk, carol_pk, _, blocklist = (
            self._build_aml_chain()
        )
        # Test with Bob (who has one coin).
        wallet = Wallet(bob_sk, bob_pk)
        owned = wallet.scan_for_coins(chain)
        result = wallet.classify_coins_by_taint(chain, blocklist)
        assert len(result["tainted"]) + len(result["untainted"]) == len(owned)

    # ── Correct taint decisions ──────────────────────────────────────────────

    def test_coin_from_clean_source_is_untainted(self):
        """
        Bob's coin comes from Alice, who has no tainted ancestry → untainted.
        """
        chain, _, _, bob_sk, bob_pk, _, _, _, blocklist = self._build_aml_chain()
        wallet = Wallet(bob_sk, bob_pk)
        wallet.scan_for_coins(chain)
        result = wallet.classify_coins_by_taint(chain, blocklist)
        assert len(result["untainted"]) == 1
        assert result["tainted"]        == []

    def test_coin_from_blocklisted_source_is_tainted(self):
        """
        Carol's coin was forwarded directly from Eve (blocklisted) → tainted.
        """
        chain, _, _, _, _, carol_sk, carol_pk, _, blocklist = self._build_aml_chain()
        wallet = Wallet(carol_sk, carol_pk)
        wallet.scan_for_coins(chain)
        result = wallet.classify_coins_by_taint(chain, blocklist)
        assert len(result["tainted"])   == 1
        assert result["untainted"]      == []

    def test_taint_propagates_through_multiple_hops(self):
        """
        Taint must follow the coin through intermediate wallets.

        Chain:
            genesis:  Eve(blocklisted) ← 50
            block 1:  Eve(50) → Carol(50)    [hop 1]
            block 2:  Carol(50)→ Dave(50)    [hop 2 — Dave should be tainted]
        """
        eve_sk,   eve_pk   = keygen()
        carol_sk, carol_pk = keygen()
        dave_sk,  dave_pk  = keygen()

        genesis = _make_genesis([{"value": 50, "recipient": eve_pk}])
        g_txid  = compute_txid(genesis["transaction"])
        chain   = [genesis]

        tx1 = _make_signed_tx(
            [(g_txid, 0, eve_sk)],
            [{"value": 50, "recipient": carol_pk}],
        )
        _append_block(chain, tx1)
        tx1_id = compute_txid(tx1)

        tx2 = _make_signed_tx(
            [(tx1_id, 0, carol_sk)],
            [{"value": 50, "recipient": dave_pk}],
        )
        _append_block(chain, tx2)

        blocklist = {eve_pk}
        wallet = Wallet(dave_sk, dave_pk)
        wallet.scan_for_coins(chain)
        result = wallet.classify_coins_by_taint(chain, blocklist)
        assert len(result["tainted"]) == 1
        assert result["untainted"]    == []

    def test_no_false_positives_for_wallet_with_no_coins(self):
        """A wallet with no coins must return two empty lists."""
        chain, _, _, _, _, _, _, _, blocklist = self._build_aml_chain()
        sk, pk = keygen()  # key that never appears in the chain
        wallet = Wallet(sk, pk)
        wallet.scan_for_coins(chain)
        result = wallet.classify_coins_by_taint(chain, blocklist)
        assert result["tainted"]   == []
        assert result["untainted"] == []


# =============================================================================
# SECTION 5 — Miner: construction and UTXO initialisation
# =============================================================================

class TestMinerConstruction:
    """
    Miner(genesis_block) initialises the miner with a chain containing just
    the genesis block.  The genesis transaction's outputs must immediately be
    available as spendable UTXOs.
    """

    def test_chain_has_one_block_after_construction(self):
        """miner.chain must contain exactly the genesis block after construction."""
        genesis = _make_genesis([{"value": 100, "recipient": keygen()[1]}])
        miner = Miner(genesis)
        assert len(miner.chain) == 1

    def test_genesis_output_is_spendable(self):
        """
        validate_transaction must accept a transaction that spends the genesis
        output, confirming that output was added to the UTXO set on construction.
        """
        alice_sk, alice_pk = keygen()
        bob_pk = keygen()[1]
        genesis = _make_genesis([{"value": 100, "recipient": alice_pk}])
        miner   = Miner(genesis)
        g_txid  = compute_txid(genesis["transaction"])

        tx = _make_signed_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": bob_pk}])
        miner.validate_transaction(tx, set())  # must not raise

    def test_nonexistent_output_is_not_spendable(self):
        """
        An output index that does not exist (e.g. index 1 of a single-output
        genesis) must not be spendable.
        """
        alice_sk, alice_pk = keygen()
        bob_pk = keygen()[1]
        genesis = _make_genesis([{"value": 100, "recipient": alice_pk}])
        miner   = Miner(genesis)
        g_txid  = compute_txid(genesis["transaction"])

        tx = _make_signed_tx([(g_txid, 1, alice_sk)], [{"value": 100, "recipient": bob_pk}])
        with pytest.raises(ValueError):
            miner.validate_transaction(tx, set())


# =============================================================================
# SECTION 6 — Miner: validate_transaction
# =============================================================================

class TestMinerValidateTransaction:
    """
    Miner.validate_transaction(tx, blocklist) checks that a transaction is
    valid before it is included in a block.  It must raise ValueError for any
    of these violations:

      • Non-existent input (the referenced UTXO does not exist)
      • Already-spent input (the UTXO has been consumed by a previous tx)
      • Bad signature (the input is not signed by the owner of the UTXO)
      • Value mismatch (sum of outputs ≠ sum of inputs)
      • AML violation (any output is paid to a blocklisted address)
      • Duplicate inputs (same UTXO referenced more than once)

    A valid transaction must pass silently (no exception raised).
    """

    def _setup(self):
        """Return (miner, genesis_txid, alice_sk, alice_pk, bob_pk)."""
        alice_sk, alice_pk = keygen()
        bob_pk = keygen()[1]
        genesis = _make_genesis([{"value": 100, "recipient": alice_pk}])
        miner   = Miner(genesis)
        g_txid  = compute_txid(genesis["transaction"])
        return miner, g_txid, alice_sk, alice_pk, bob_pk

    def test_valid_transaction_passes(self):
        """A correctly signed, balanced transaction must not raise."""
        miner, g_txid, alice_sk, _, bob_pk = self._setup()
        tx = _make_signed_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": bob_pk}])
        miner.validate_transaction(tx, set())  # must not raise

    def test_nonexistent_utxo_rejected(self):
        """Spending a UTXO that was never created must raise ValueError."""
        miner, _, alice_sk, _, bob_pk = self._setup()
        fake_txid = "a" * 64
        tx = _make_signed_tx([(fake_txid, 0, alice_sk)], [{"value": 100, "recipient": bob_pk}])
        with pytest.raises(ValueError):
            miner.validate_transaction(tx, set())

    def test_bad_signature_rejected(self):
        """A transaction whose signature does not match the UTXO owner must raise ValueError."""
        miner, g_txid, alice_sk, _, bob_pk = self._setup()
        tx = _make_signed_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": bob_pk}])
        tx["inputs"][0]["signature"] = "deadbeef" * 16  # corrupt the signature
        with pytest.raises(ValueError):
            miner.validate_transaction(tx, set())

    def test_wrong_signer_rejected(self):
        """Signing with the wrong private key (not the UTXO owner) must raise ValueError."""
        alice_sk, alice_pk = keygen()
        bob_sk,   bob_pk   = keygen()
        genesis = _make_genesis([{"value": 100, "recipient": alice_pk}])
        miner   = Miner(genesis)
        g_txid  = compute_txid(genesis["transaction"])

        # Bob tries to spend Alice's coin by signing with his own key.
        tx = _make_signed_tx([(g_txid, 0, bob_sk)], [{"value": 100, "recipient": bob_pk}])
        with pytest.raises(ValueError):
            miner.validate_transaction(tx, set())

    def test_output_value_exceeds_input_raises(self):
        """Creating coins out of thin air (outputs > inputs) must raise ValueError."""
        miner, g_txid, alice_sk, _, bob_pk = self._setup()
        tx = {
            "inputs":  [{"prev_txid": g_txid, "prev_out_idx": 0, "signature": None}],
            "outputs": [{"value": 101, "recipient": bob_pk}],
        }
        signing_bytes = compute_signing_bytes(tx)
        tx["inputs"][0]["signature"] = sign(alice_sk, signing_bytes)
        with pytest.raises(ValueError):
            miner.validate_transaction(tx, set())

    def test_output_value_below_input_raises(self):
        """Destroying coins (outputs < inputs) must raise ValueError."""
        miner, g_txid, alice_sk, _, bob_pk = self._setup()
        tx = {
            "inputs":  [{"prev_txid": g_txid, "prev_out_idx": 0, "signature": None}],
            "outputs": [{"value": 99, "recipient": bob_pk}],
        }
        signing_bytes = compute_signing_bytes(tx)
        tx["inputs"][0]["signature"] = sign(alice_sk, signing_bytes)
        with pytest.raises(ValueError):
            miner.validate_transaction(tx, set())

    def test_aml_output_to_blocklisted_address_rejected(self):
        """Any output paid to a blocklisted address must raise ValueError (AML check)."""
        alice_sk, alice_pk = keygen()
        eve_sk,   eve_pk   = keygen()
        genesis = _make_genesis([{"value": 100, "recipient": alice_pk}])
        miner   = Miner(genesis)
        g_txid  = compute_txid(genesis["transaction"])

        tx = _make_signed_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": eve_pk}])
        with pytest.raises(ValueError):
            miner.validate_transaction(tx, {eve_pk})

    def test_duplicate_inputs_rejected(self):
        """Using the same UTXO twice in one transaction must raise ValueError."""
        miner, g_txid, _, _, bob_pk = self._setup()
        tx = {
            "inputs": [
                {"prev_txid": g_txid, "prev_out_idx": 0, "signature": "aa"},
                {"prev_txid": g_txid, "prev_out_idx": 0, "signature": "aa"},
            ],
            "outputs": [{"value": 200, "recipient": bob_pk}],
        }
        with pytest.raises(ValueError):
            miner.validate_transaction(tx, set())


# =============================================================================
# SECTION 7 — Miner: append_block
# =============================================================================

class TestMinerAppendBlock:
    """
    Miner.append_block(tx, blocklist=set()) validates tx, builds a new block
    with prev_hash pointing to the current chain tip, and appends it to
    miner.chain.

    After a successful append:
      - miner.chain grows by one block
      - the new block's prev_hash equals compute_block_hash(chain[-2])
      - inputs consumed by tx are no longer spendable
      - outputs created by tx are now spendable

    For invalid transactions the chain must remain unchanged.
    """

    def test_chain_grows_by_one_on_valid_tx(self):
        """A valid transaction must cause miner.chain to grow by exactly one block."""
        alice_sk, alice_pk = keygen()
        bob_pk = keygen()[1]
        genesis = _make_genesis([{"value": 100, "recipient": alice_pk}])
        miner   = Miner(genesis)
        g_txid  = compute_txid(genesis["transaction"])

        tx = _make_signed_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": bob_pk}])
        miner.append_block(tx)
        assert len(miner.chain) == 2

    def test_new_block_prev_hash_correct(self):
        """The appended block's prev_hash must equal the hash of the previous block."""
        alice_sk, alice_pk = keygen()
        bob_pk = keygen()[1]
        genesis = _make_genesis([{"value": 100, "recipient": alice_pk}])
        miner   = Miner(genesis)
        g_txid  = compute_txid(genesis["transaction"])

        tx = _make_signed_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": bob_pk}])
        miner.append_block(tx)
        assert miner.chain[1]["prev_hash"] == compute_block_hash(genesis)

    def test_spent_input_no_longer_spendable_after_append(self):
        """After append_block, the consumed UTXO must not be spendable again."""
        alice_sk, alice_pk = keygen()
        bob_pk = keygen()[1]
        genesis = _make_genesis([{"value": 100, "recipient": alice_pk}])
        miner   = Miner(genesis)
        g_txid  = compute_txid(genesis["transaction"])

        tx = _make_signed_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": bob_pk}])
        miner.append_block(tx)

        # Try to spend the same coin again — must fail.
        tx2 = _make_signed_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": bob_pk}])
        with pytest.raises(ValueError):
            miner.validate_transaction(tx2, set())

    def test_new_output_spendable_after_append(self):
        """After append_block, the newly created output must be spendable."""
        alice_sk, alice_pk = keygen()
        bob_sk,   bob_pk   = keygen()
        carol_pk = keygen()[1]
        genesis = _make_genesis([{"value": 100, "recipient": alice_pk}])
        miner   = Miner(genesis)
        g_txid  = compute_txid(genesis["transaction"])

        tx = _make_signed_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": bob_pk}])
        miner.append_block(tx)
        new_txid = compute_txid(tx)

        # Bob's new output should be spendable.
        tx2 = _make_signed_tx([(new_txid, 0, bob_sk)], [{"value": 100, "recipient": carol_pk}])
        miner.validate_transaction(tx2, set())  # must not raise

    def test_invalid_tx_does_not_mutate_chain(self):
        """If append_block raises, miner.chain must remain unchanged."""
        alice_sk, alice_pk = keygen()
        genesis = _make_genesis([{"value": 100, "recipient": alice_pk}])
        miner   = Miner(genesis)
        original_len = len(miner.chain)

        fake_txid = "f" * 64
        tx = _make_signed_tx([(fake_txid, 0, alice_sk)], [{"value": 100, "recipient": alice_pk}])
        try:
            miner.append_block(tx)
        except ValueError:
            pass

        assert len(miner.chain) == original_len

    def test_double_spend_rejected(self):
        """Spending the same UTXO in two separate blocks must fail on the second attempt."""
        alice_sk, alice_pk = keygen()
        bob_pk   = keygen()[1]
        carol_pk = keygen()[1]
        genesis  = _make_genesis([{"value": 100, "recipient": alice_pk}])
        miner    = Miner(genesis)
        g_txid   = compute_txid(genesis["transaction"])

        tx1 = _make_signed_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": bob_pk}])
        miner.append_block(tx1)  # valid

        tx2 = _make_signed_tx([(g_txid, 0, alice_sk)], [{"value": 100, "recipient": carol_pk}])
        with pytest.raises(ValueError):
            miner.append_block(tx2)  # double-spend — must fail
