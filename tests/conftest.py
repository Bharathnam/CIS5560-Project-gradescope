"""
tests/conftest.py — Shared pytest fixtures for the CIS 5560 test suite.

All fixtures generate cryptographic test data from scratch so the test suite
is fully self-contained (no pre-generated chain files required).

Fixture dependency graph:
  keys
    └─> genesis_block, blocklist_set
          └─> simple_chain, aml_chain, utxo_simple, utxo_aml
                └─> (used by individual tests)
"""

import sys
import os

import pytest

# Ensure project root is on the path so we can import solution modules.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto_utils import keygen, sign
from chain_utils import compute_txid, compute_block_hash, compute_signing_bytes

# Import from the reference solution so the fixtures are always correct.
from solutions.miner import Miner


# ---------------------------------------------------------------------------
# Helpers (not fixtures)
# ---------------------------------------------------------------------------

def _make_signed_tx(inputs_info, outputs):
    """
    Build and sign a transaction.

    inputs_info: [(prev_txid, prev_out_idx, secret_key_hex), ...]
    outputs:     [{"value": int, "recipient": pk_hex}, ...]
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


def _append_block(chain, transaction):
    prev_hash = compute_block_hash(chain[-1])
    chain.append({"prev_hash": prev_hash, "transaction": transaction})
    return chain


# ---------------------------------------------------------------------------
# Core fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def keys():
    """
    Generate five secp256k1 keypairs, returned as a dict keyed by name.

    {
        "alice": (sk_hex, pk_hex),
        "bob":   (sk_hex, pk_hex),
        "carol": (sk_hex, pk_hex),
        "dave":  (sk_hex, pk_hex),
        "eve":   (sk_hex, pk_hex),   # will be blocklisted
    }
    """
    return {
        "alice": keygen(),
        "bob":   keygen(),
        "carol": keygen(),
        "dave":  keygen(),
        "eve":   keygen(),
    }


@pytest.fixture(scope="session")
def blocklist_set(keys):
    """A set containing only Eve's public key."""
    return {keys["eve"][1]}


@pytest.fixture(scope="session")
def genesis_block(keys):
    """
    Genesis block: Alice gets 100, Bob gets 50.

    {
        "prev_hash": None,
        "transaction": {
            "inputs": [],
            "outputs": [
                {"value": 100, "recipient": alice_pk},
                {"value": 50,  "recipient": bob_pk},
            ]
        }
    }
    """
    alice_pk = keys["alice"][1]
    bob_pk   = keys["bob"][1]
    tx = {
        "inputs": [],
        "outputs": [
            {"value": 100, "recipient": alice_pk},
            {"value": 50,  "recipient": bob_pk},
        ],
    }
    return {"prev_hash": None, "transaction": tx}


@pytest.fixture(scope="session")
def genesis_aml_block(keys):
    """
    AML genesis block: Alice gets 100, Eve (blocklisted) gets 50.
    """
    alice_pk = keys["alice"][1]
    eve_pk   = keys["eve"][1]
    tx = {
        "inputs": [],
        "outputs": [
            {"value": 100, "recipient": alice_pk},
            {"value": 50,  "recipient": eve_pk},
        ],
    }
    return {"prev_hash": None, "transaction": tx}


# ---------------------------------------------------------------------------
# Simple chain fixture
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def simple_chain(keys, genesis_block):
    """
    A 5-block chain (genesis + 4 transactions) for basic UTXO testing.

    Block 0 (genesis): Alice←100, Bob←50
    Block 1: Alice (100) → 40→Bob, 60→Alice
    Block 2: Bob   (50)  → 30→Carol, 20→Bob
    Block 3: Bob   (tx1 out0=40) → 40→Dave
    Block 4: Alice (tx1 out1=60) → 60→Carol

    Final UTXOs:
        (tx2, 0): 30 → Carol
        (tx2, 1): 20 → Bob
        (tx3, 0): 40 → Dave
        (tx4, 0): 60 → Carol
    """
    alice_sk, alice_pk = keys["alice"]
    bob_sk,   bob_pk   = keys["bob"]
    carol_pk = keys["carol"][1]
    dave_pk  = keys["dave"][1]

    chain = [genesis_block]
    g_txid = compute_txid(genesis_block["transaction"])

    tx1 = _make_signed_tx(
        [(g_txid, 0, alice_sk)],
        [{"value": 40, "recipient": bob_pk}, {"value": 60, "recipient": alice_pk}],
    )
    _append_block(chain, tx1)
    tx1_id = compute_txid(tx1)

    tx2 = _make_signed_tx(
        [(g_txid, 1, bob_sk)],
        [{"value": 30, "recipient": carol_pk}, {"value": 20, "recipient": bob_pk}],
    )
    _append_block(chain, tx2)
    tx2_id = compute_txid(tx2)

    tx3 = _make_signed_tx(
        [(tx1_id, 0, bob_sk)],
        [{"value": 40, "recipient": dave_pk}],
    )
    _append_block(chain, tx3)

    tx4 = _make_signed_tx(
        [(tx1_id, 1, alice_sk)],
        [{"value": 60, "recipient": carol_pk}],
    )
    _append_block(chain, tx4)

    return chain


# ---------------------------------------------------------------------------
# AML chain fixture
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def aml_chain(keys, genesis_aml_block):
    """
    A 6-block chain that exercises taint tracing and miner-side AML.

    Block 0 (genesis): Alice←100, Eve(blocklisted)←50
    Block 1: Eve  (50)        → 50→Carol           [tainted path starts]
    Block 2: Carol(50)        → 25→Dave, 25→Carol  [Dave and Carol: tainted]
    Block 3: Alice(100)       → 40→Bob, 60→Alice   [Bob and Alice: untainted]
    Block 4: Alice(60 change) → 60→Dave            [Dave's second coin: untainted]
    Block 5: Dave (tainted 25)→ 25→Bob             [Bob's second coin: tainted]

    Final owned UTXOs by holder:
        Bob:   tx3 out0 (40, untainted), tx5 out0 (25, tainted)
        Carol: tx2 out1 (25, tainted)
        Dave:  tx4 out0 (60, untainted)
    """
    alice_sk, alice_pk = keys["alice"]
    bob_pk             = keys["bob"][1]
    carol_sk, carol_pk = keys["carol"]
    dave_sk,  dave_pk  = keys["dave"]
    eve_sk,   eve_pk   = keys["eve"]

    chain = [genesis_aml_block]
    g_txid = compute_txid(genesis_aml_block["transaction"])

    # Block 1: Eve → Carol
    tx1 = _make_signed_tx(
        [(g_txid, 1, eve_sk)],
        [{"value": 50, "recipient": carol_pk}],
    )
    _append_block(chain, tx1)
    tx1_id = compute_txid(tx1)

    # Block 2: Carol → Dave + Carol
    tx2 = _make_signed_tx(
        [(tx1_id, 0, carol_sk)],
        [{"value": 25, "recipient": dave_pk}, {"value": 25, "recipient": carol_pk}],
    )
    _append_block(chain, tx2)
    tx2_id = compute_txid(tx2)

    # Block 3: Alice → Bob + Alice
    tx3 = _make_signed_tx(
        [(g_txid, 0, alice_sk)],
        [{"value": 40, "recipient": bob_pk}, {"value": 60, "recipient": alice_pk}],
    )
    _append_block(chain, tx3)
    tx3_id = compute_txid(tx3)

    # Block 4: Alice → Dave
    tx4 = _make_signed_tx(
        [(tx3_id, 1, alice_sk)],
        [{"value": 60, "recipient": dave_pk}],
    )
    _append_block(chain, tx4)
    tx4_id = compute_txid(tx4)

    # Block 5: Dave (tainted) → Bob
    tx5 = _make_signed_tx(
        [(tx2_id, 0, dave_sk)],
        [{"value": 25, "recipient": bob_pk}],
    )
    _append_block(chain, tx5)

    return chain


# ---------------------------------------------------------------------------
# Large-chain fixture for head-tracking / incremental-scan tests
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def large_chain_and_head(keys):
    """
    Returns (full_chain, pre_scan_chain) for incremental-scan performance tests.

    pre_scan_chain: 500 filler blocks, all with empty transactions (no outputs
        for any wallet).  The wallet can scan these to establish its head.
    full_chain: pre_scan_chain + exactly one new block whose single output pays
        42 coins to Alice.

    The pre_scan_chain and full_chain share the same list objects up to block
    499, so building both is cheap.
    """
    alice_pk = keys["alice"][1]

    N_FILLER = 500
    genesis = {"prev_hash": None, "transaction": {"inputs": [], "outputs": []}}
    chain = [genesis]
    for _ in range(N_FILLER - 1):
        prev_hash = compute_block_hash(chain[-1])
        chain.append({"prev_hash": prev_hash, "transaction": {"inputs": [], "outputs": []}})

    pre_scan_chain = list(chain)  # snapshot: first N_FILLER blocks

    # Append one block that pays Alice 42 coins.
    new_tx = {"inputs": [], "outputs": [{"value": 42, "recipient": alice_pk}]}
    prev_hash = compute_block_hash(chain[-1])
    full_chain = chain + [{"prev_hash": prev_hash, "transaction": new_tx}]

    return full_chain, pre_scan_chain
