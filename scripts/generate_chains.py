"""
scripts/generate_chains.py — Generate canonical chain fixtures for CIS 5560.

Run once from the project root to produce:
  chains/genesis.json
  chains/chain_simple.json
  chains/chain_aml.json
  blocklist.json
  chains/test_keys.json   (WARNING: contains raw private keys — for testing only)

Usage:
    cd /path/to/project
    python scripts/generate_chains.py

All chain files are consumed by the test suite and may also be inspected
manually by students.
"""

import json
import os
import sys

# Allow running from the project root without installing the package.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto_utils import keygen, sign
from chain_utils import compute_txid, compute_block_hash, compute_signing_bytes, save_chain


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_genesis(outputs: list[dict]) -> dict:
    """Build a genesis block (prev_hash=None, no inputs)."""
    tx = {"inputs": [], "outputs": outputs}
    return {"prev_hash": None, "transaction": tx}


def make_transaction(
    inputs_info: list[tuple[str, int, str]],   # [(prev_txid, prev_out_idx, signer_sk), ...]
    outputs: list[dict],
) -> dict:
    """
    Build and sign a transaction.

    inputs_info: list of (prev_txid, prev_out_idx, secret_key_hex)
    outputs:     list of {"value": int, "recipient": pk_hex}
    """
    # Build the unsigned transaction first (signatures = None).
    tx = {
        "inputs": [
            {"prev_txid": prev_txid, "prev_out_idx": prev_out_idx, "signature": None}
            for prev_txid, prev_out_idx, _ in inputs_info
        ],
        "outputs": outputs,
    }

    # Compute signing bytes (canonical JSON with all signatures = null).
    signing_bytes = compute_signing_bytes(tx)

    # Fill in signatures.
    for i, (_, _, sk_hex) in enumerate(inputs_info):
        tx["inputs"][i]["signature"] = sign(sk_hex, signing_bytes)

    return tx


def append_block(chain: list[dict], transaction: dict) -> list[dict]:
    """Append a pre-built, pre-signed transaction as a new block."""
    prev_hash = compute_block_hash(chain[-1])
    chain.append({"prev_hash": prev_hash, "transaction": transaction})
    return chain


# ---------------------------------------------------------------------------
# Main generation
# ---------------------------------------------------------------------------

def main():
    chains_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "chains")
    project_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    os.makedirs(chains_dir, exist_ok=True)

    print("Generating keypairs...")
    alice_sk, alice_pk = keygen()
    bob_sk,   bob_pk   = keygen()
    carol_sk, carol_pk = keygen()
    dave_sk,  dave_pk  = keygen()
    eve_sk,   eve_pk   = keygen()   # Eve will be blocklisted

    keys = {
        "alice": {"secret_key": alice_sk, "public_key": alice_pk},
        "bob":   {"secret_key": bob_sk,   "public_key": bob_pk},
        "carol": {"secret_key": carol_sk, "public_key": carol_pk},
        "dave":  {"secret_key": dave_sk,  "public_key": dave_pk},
        "eve":   {"secret_key": eve_sk,   "public_key": eve_pk},
    }

    # Save keys (WARNING: raw private keys — for testing only).
    keys_path = os.path.join(chains_dir, "test_keys.json")
    with open(keys_path, "w") as fh:
        json.dump(keys, fh, indent=2)
    print(f"  Saved test keys → {keys_path}")
    print("  WARNING: test_keys.json contains raw private keys. Do not share.")

    # -----------------------------------------------------------------------
    # Blocklist: Eve is bad.
    # -----------------------------------------------------------------------
    blocklist = [eve_pk]
    blocklist_path = os.path.join(project_dir, "blocklist.json")
    with open(blocklist_path, "w") as fh:
        json.dump(blocklist, fh, indent=2)
    print(f"  Saved blocklist → {blocklist_path}")

    # -----------------------------------------------------------------------
    # Genesis block: Alice gets 100, Bob gets 50.
    # -----------------------------------------------------------------------
    genesis = make_genesis([
        {"value": 100, "recipient": alice_pk},
        {"value": 50,  "recipient": bob_pk},
    ])
    genesis_path = os.path.join(chains_dir, "genesis.json")
    with open(genesis_path, "w") as fh:
        json.dump(genesis, fh, indent=2)
    print(f"  Saved genesis → {genesis_path}")

    genesis_txid = compute_txid(genesis["transaction"])

    # -----------------------------------------------------------------------
    # chain_simple.json
    # A 5-block chain demonstrating basic UTXO mechanics.
    #
    # Block 0 (genesis): Alice←100, Bob←50
    # Block 1: Alice sends 40 to Bob, keeps 60 change.
    # Block 2: Bob sends 30 to Carol, keeps 70 change. (Bob has 50+40=90 total)
    # Block 3: Alice sends 60 to Dave (all her change from block 1).
    # Block 4: Carol sends 10 to Alice, keeps 20 change.
    # -----------------------------------------------------------------------
    print("\nBuilding chain_simple.json...")
    chain_simple = [genesis]

    # Block 1: Alice spends genesis output 0 (100) → 40 to Bob, 60 change to Alice.
    tx1 = make_transaction(
        inputs_info=[(genesis_txid, 0, alice_sk)],
        outputs=[
            {"value": 40, "recipient": bob_pk},
            {"value": 60, "recipient": alice_pk},
        ],
    )
    append_block(chain_simple, tx1)
    tx1_id = compute_txid(tx1)

    # Block 2: Bob spends genesis output 1 (50) → 30 to Carol, 20 change to Bob.
    tx2 = make_transaction(
        inputs_info=[(genesis_txid, 1, bob_sk)],
        outputs=[
            {"value": 30, "recipient": carol_pk},
            {"value": 20, "recipient": bob_pk},
        ],
    )
    append_block(chain_simple, tx2)
    tx2_id = compute_txid(tx2)

    # Block 3: Bob spends tx1 output 0 (40) → 40 to Dave.
    tx3 = make_transaction(
        inputs_info=[(tx1_id, 0, bob_sk)],
        outputs=[
            {"value": 40, "recipient": dave_pk},
        ],
    )
    append_block(chain_simple, tx3)
    tx3_id = compute_txid(tx3)

    # Block 4: Alice spends tx1 output 1 (60) → 60 to Carol.
    tx4 = make_transaction(
        inputs_info=[(tx1_id, 1, alice_sk)],
        outputs=[
            {"value": 60, "recipient": carol_pk},
        ],
    )
    append_block(chain_simple, tx4)
    tx4_id = compute_txid(tx4)

    simple_path = os.path.join(chains_dir, "chain_simple.json")
    save_chain(chain_simple, simple_path)
    print(f"  Saved {len(chain_simple)}-block chain → {simple_path}")

    # -----------------------------------------------------------------------
    # chain_aml.json
    # A chain that exercises miner-side AML and wallet taint tracing.
    #
    # Blocklist: [eve_pk]
    #
    # Genesis:  Alice←100, Eve←50 (Eve is blocklisted — gets coins at genesis
    #           before any AML was enforced on the chain itself)
    # Block 1:  Eve spends her 50 → sends 50 to Carol.
    #           (VALID: no output pays TO a blocklisted address — Eve is
    #            paying Carol, not herself)
    # Block 2:  Carol spends her 50 → sends 25 to Dave, 25 change to Carol.
    # Block 3:  Alice spends her 100 → sends 40 to Bob, 60 change to Alice.
    # Block 4:  Alice spends her 60 change → sends 60 to Dave.
    # Block 5:  Dave spends his 25 (tainted) → sends 25 to Bob.
    #
    # After scanning, for a wallet holding Alice's key:
    #   Owned UTXOs: none (Alice spent both her coins).
    # For a wallet holding Bob's key:
    #   Owned UTXOs: 40 (from block 3, untainted) + 25 (from block 5, tainted)
    # For a wallet holding Carol's key:
    #   Owned UTXOs: 25 change (from block 2, tainted)
    # For a wallet holding Dave's key:
    #   Owned UTXOs: 60 (from block 4, untainted)
    # -----------------------------------------------------------------------
    print("\nBuilding chain_aml.json...")

    genesis_aml = make_genesis([
        {"value": 100, "recipient": alice_pk},
        {"value": 50,  "recipient": eve_pk},
    ])
    chain_aml = [genesis_aml]
    g_aml_txid = compute_txid(genesis_aml["transaction"])

    # Block 1: Eve→Carol 50.
    aml_tx1 = make_transaction(
        inputs_info=[(g_aml_txid, 1, eve_sk)],
        outputs=[{"value": 50, "recipient": carol_pk}],
    )
    append_block(chain_aml, aml_tx1)
    aml_tx1_id = compute_txid(aml_tx1)

    # Block 2: Carol spends 50 → 25 to Dave, 25 change to Carol.
    aml_tx2 = make_transaction(
        inputs_info=[(aml_tx1_id, 0, carol_sk)],
        outputs=[
            {"value": 25, "recipient": dave_pk},
            {"value": 25, "recipient": carol_pk},
        ],
    )
    append_block(chain_aml, aml_tx2)
    aml_tx2_id = compute_txid(aml_tx2)

    # Block 3: Alice spends 100 → 40 to Bob, 60 to Alice.
    aml_tx3 = make_transaction(
        inputs_info=[(g_aml_txid, 0, alice_sk)],
        outputs=[
            {"value": 40, "recipient": bob_pk},
            {"value": 60, "recipient": alice_pk},
        ],
    )
    append_block(chain_aml, aml_tx3)
    aml_tx3_id = compute_txid(aml_tx3)

    # Block 4: Alice spends 60 change → 60 to Dave.
    aml_tx4 = make_transaction(
        inputs_info=[(aml_tx3_id, 1, alice_sk)],
        outputs=[
            {"value": 60, "recipient": dave_pk},
        ],
    )
    append_block(chain_aml, aml_tx4)
    aml_tx4_id = compute_txid(aml_tx4)

    # Block 5: Dave spends his tainted 25 (from block 2) → 25 to Bob.
    aml_tx5 = make_transaction(
        inputs_info=[(aml_tx2_id, 0, dave_sk)],
        outputs=[{"value": 25, "recipient": bob_pk}],
    )
    append_block(chain_aml, aml_tx5)
    aml_tx5_id = compute_txid(aml_tx5)

    aml_path = os.path.join(chains_dir, "chain_aml.json")
    save_chain(chain_aml, aml_path)
    print(f"  Saved {len(chain_aml)}-block chain → {aml_path}")

    # -----------------------------------------------------------------------
    # Summary
    # -----------------------------------------------------------------------
    print("\nDone. Generated files:")
    print(f"  {genesis_path}")
    print(f"  {simple_path}")
    print(f"  {aml_path}")
    print(f"  {blocklist_path}")
    print(f"  {keys_path}")
    print("\nExpected final UTXO state (chain_aml.json):")
    print(f"  Bob   (untainted): aml_tx3 out 0 = 40")
    print(f"  Bob   (tainted):   aml_tx5 out 0 = 25")
    print(f"  Carol (tainted):   aml_tx2 out 1 = 25")
    print(f"  Dave  (untainted): aml_tx4 out 0 = 60")


if __name__ == "__main__":
    main()
