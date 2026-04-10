"""
tests/conftest_private.py — Private fixtures for the CIS 5560 grading suite.

Not included in the student-facing distribution. Imported explicitly by
private test files that require these fixtures.
"""

import pytest

from models import Block, Blockchain
from chain_utils import compute_block_hash
from transaction import Transaction
from tests.conftest import _make_genesis_block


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

    The genesis block uses a timestamp-derived prev_hash (not null).
    """
    alice_addr = keys["alice"][1]

    N_FILLER = 500
    empty_tx = Transaction.from_dict({"txinputs": [], "txoutputs": []})
    genesis = _make_genesis_block(empty_tx)
    chain = Blockchain([genesis])
    for _ in range(N_FILLER - 1):
        prev_hash = compute_block_hash(chain[-1])
        chain.append(Block(
            prev_hash=prev_hash,
            transaction=Transaction.from_dict({"txinputs": [], "txoutputs": []}),
        ))

    pre_scan_chain = Blockchain(list(chain.blocks))  # snapshot

    new_tx = Transaction.from_dict({
        "txinputs": [],
        "txoutputs": [{"value": 42, "recipient": alice_addr}],
    })
    prev_hash = compute_block_hash(chain[-1])
    full_chain = Blockchain(list(chain.blocks) + [Block(prev_hash=prev_hash, transaction=new_tx)])

    return full_chain, pre_scan_chain
