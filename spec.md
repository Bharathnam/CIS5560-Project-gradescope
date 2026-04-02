# CIS 5560 — Blockchain Project Specification

## 1. Overview

In this project you will implement two core components of a simplified, local blockchain system in Python:

- **`miner.py`** — a `Miner` class that maintains a blockchain, validates transactions, and enforces Anti-Money Laundering (AML) rules.
- **`wallet.py`** — a `Wallet` class that manages encrypted keys, scans the blockchain to find owned coins, and classifies them by taint.
- **`models.py`** (provided) — data model classes for `Transaction`, `Block`, and `Blockchain`.

Both files are provided as stubs. Your task is to implement every method marked `raise NotImplementedError`. You are free to add any helper methods, attributes, or internal data structures you need — the only requirement is that the public API (method names, arguments, and return types) stays exactly as specified.

You may import from `crypto_utils`, `chain_utils`, `models`, and the Python standard library. **Do not add third-party packages.**

---

## 2. Background

### Blockchains

A blockchain is an ordered, append-only list of **blocks**. Each block contains:

- `prev_hash` — the SHA-256 hash of the previous block (or `null` for the very first block, called the **genesis block**).
- `transaction` — a single transaction.

Linking each block to its predecessor via a hash creates a tamper-evident chain: changing any block would change its hash, breaking every block after it.

In this project there is no networking, no consensus protocol, and no forks. The chain is maintained by a single miner.

The provided `models.py` defines explicit classes for this structure:

- `Transaction`
- `Block`
- `Blockchain`

These classes expose `to_dict()` / `from_dict()` helpers so they can interoperate
with existing helpers that operate on dict/list JSON structures.

### Transactions and UTXOs

A **transaction** moves coins from one or more owners to one or more recipients. It contains:

- **inputs** — references to previously created outputs (each identified by a `prev_txid` and `prev_out_idx`), along with an ECDSA signature proving ownership.
- **outputs** — new coin allocations, each specifying a `value` (integer) and a `recipient` (a compressed secp256k1 public key).

Important: output recipients in a transaction do **not** need to be unique.
The same recipient may appear in multiple outputs in the same transaction.
This is why inputs reference outputs by `(prev_txid, prev_out_idx)` rather than
by recipient public key.

The provided `models.py` makes this explicit with these classes:

```python
TxInput(prev_txid: str, prev_out_idx: int, signature: str | None)
TxOutput(value: int, recipient: str)
Transaction(inputs: list[TxInput], outputs: list[TxOutput])
Block(prev_hash: str | None, transaction: Transaction)
Blockchain(blocks: list[Block])
```

`to_dict()` / `from_dict()` helpers are provided so these classes can interoperate
with JSON parsing and hashing helpers.

The canonical bookkeeping model is the **UTXO set** (Unspent Transaction Output set). An output is "unspent" until a transaction claims it as an input. Only UTXOs can be spent. The rules are:

1. Every input must reference a UTXO that currently exists.
2. The input must be signed by the private key corresponding to the UTXO's `recipient` field.
3. Total output value must equal total input value — no coins may be created or destroyed.

The **genesis transaction** is special: it has no inputs and creates coins from nothing. This is the only permitted coin-creation event.

A **transaction identifier** (`txid`) is the SHA-256 hash of the full transaction (including signatures), encoded as a 64-character lowercase hex string.

### Keys and Signatures

This project uses secp256k1 ECDSA keys (the same curve as Bitcoin):

- **Private key** — 32 bytes, kept secret, used to sign.
- **Public key** — 33 bytes (compressed), used as an address and to verify signatures.

Signing is done over the **signing bytes**: the canonical JSON of the transaction with every `signature` field set to `null`. This avoids a circular dependency (you cannot sign data that already contains the signature).

`crypto_utils.py` provides `keygen()`, `sign(sk, data)`, and `verify(pk, data, sig)`. `chain_utils.py` provides `compute_txid`, `compute_block_hash`, and `compute_signing_bytes`. **Read the docstrings in those files** — they describe the exact input and output formats for every function.

### Anti-Money Laundering (AML)

AML is the practice of preventing proceeds from illegal activity from circulating freely. In this system, a **blocklist** is a set of public key addresses associated with sanctioned entities.

The system enforces AML at two levels:

1. **Miner-side (preventive):** The miner refuses to include any transaction that pays an output to a blocklisted address. This stops new tainted funds from entering circulation.

2. **Wallet-side (analytical):** Even if tainted funds already exist on the chain, a wallet owner may want to know whether any of their own coins can be traced back to a blocklisted address. A coin is **tainted** if any output anywhere in its full ancestry (following transaction inputs recursively back to genesis) was ever paid to a blocklisted address.

---

## 3. Getting Started

### Install Python

This project requires Python 3.10 or later. If you do not have it:

- **macOS / Linux:** We recommend [pyenv](https://github.com/pyenv/pyenv) or downloading directly from [python.org](https://www.python.org/downloads/).
- **Windows:** Download the installer from [python.org](https://www.python.org/downloads/). Make sure "Add Python to PATH" is checked during installation.

Verify your installation:

```bash
python3 --version   # should print 3.10 or higher
```

### Set up the project environment

From the project root directory:

```bash
# Create a virtual environment
python3 -m venv .venv

# Activate it
source .venv/bin/activate        # macOS / Linux
.venv\Scripts\activate           # Windows

# Install dependencies
pip install -r requirements.txt
```

The only dependencies are `cryptography` (for ECDSA and AES-GCM) and `pytest` (for testing).

### Explore the provided files

Before writing any code, read through these files:

| File | Purpose |
|------|---------|
| `crypto_utils.py` | Key generation, signing, verification, KDF, encryption/decryption |
| `chain_utils.py` | Block/transaction parsing, hashing helpers |
| `models.py` | Provided classes: `Transaction`, `Block`, `Blockchain` |
| `miner.py` | Your `Miner` stub — implement this |
| `wallet.py` | Your `Wallet` stub — implement this |
| `tests/test_micro.py` | The student-facing test suite (see §6) |

---

## 4. Miner

### What the miner does

The `Miner` class maintains the blockchain and a set of unspent outputs. It validates incoming transactions against both the UTXO set and an AML blocklist, and appends valid transactions as new blocks.

### Methods to implement

#### `__init__(genesis_block)`

Initialize the miner from a genesis block. `genesis_block` may be a `Block`
instance or an equivalent dict. After construction, `self.chain` must contain
exactly the genesis block. The genesis transaction's outputs must immediately
be available as spendable UTXOs.

You must choose a data structure to track unspent outputs. Include a short comment in your code explaining what you chose and why it is appropriate. Consider what operations this data structure needs to support efficiently.

Internal helpers are up to you (for example, a private method that updates UTXO
state). Helper method names and internal attributes are not part of the grading
contract.

#### `validate_transaction(transaction, blocklist)`

Check a transaction against the current UTXO state. `transaction` may be a
`Transaction` instance or an equivalent dict. Raise `ValueError` (with a
descriptive message) if any of the following fail:

1. **No duplicate inputs** — the same output cannot be spent twice within a single transaction.
2. **All inputs exist** — every referenced `(prev_txid, prev_out_idx)` pair must be an unspent output.
3. **Valid signatures** — each input must carry a valid ECDSA signature from the owner of the referenced output. Use `compute_signing_bytes(transaction)` to obtain the bytes to verify, and `verify()` from `crypto_utils`.
4. **Value conservation** — the sum of output values must equal the sum of input values.
5. **AML compliance** — no output may pay to an address in `blocklist`.

Return `None` (implicitly) if all checks pass.

No additional uniqueness rule is imposed on output recipients. Multiple outputs
to the same recipient are valid.

#### `append_block(transaction, blocklist=None)`

Validate the transaction, then append it to the chain as a new block.
`transaction` may be a `Transaction` instance or an equivalent dict. The new
block's `prev_hash` must equal `compute_block_hash(self.chain[-1])`. If
validation fails, the chain and UTXO state must remain entirely unchanged.

---

## 5. Wallet

### What the wallet does

The `Wallet` class stores a secp256k1 keypair, scans the blockchain to find outputs owned by this wallet, and classifies those outputs by their taint status.

Like `Miner`, wallet grading is contract-based: tests call public methods and
validate behavior. Tests must not rely on internal attribute names or data
structure choices.

### Methods to implement

#### `create(passphrase)` *(class method)*

Generate a fresh keypair and return a new `Wallet` instance.

#### `save(passphrase)` → `dict`

Encrypt the wallet's private key and return a wallet-file dict. The format is:

```json
{
    "version":    1,
    "kdf":        "scrypt",
    "kdf_params": {"n": 16384, "r": 8, "p": 1},
    "salt":       "<16-byte hex>",
    "nonce":      "<12-byte hex>",
    "ciphertext": "<AES ciphertext + 16-byte tag, hex>"
}
```

Use `kdf()` from `crypto_utils` to derive a 32-byte AES-256 key from the passphrase and salt. Use `aes_encrypt()` to encrypt. **Each `save()` call must generate a fresh random salt** so that two saves with the same passphrase produce different ciphertexts.

#### `load(wallet_file, passphrase)` *(class method)*

Decrypt a wallet-file dict and return the reconstructed `Wallet`. Raise `ValueError` if the passphrase is wrong or the file is malformed.

#### `get_secret_key()` → `str`

Return this wallet's 32-byte private key hex string.

#### `get_public_key()` → `str`

Return this wallet's 33-byte compressed public key hex string.

#### `get_head()` → `str | None`

Return the hash of the last block this wallet has processed, or `None` if it
has not scanned a chain yet.

#### `scan_for_coins(chain)` → `list[dict]`

Scan the blockchain and return the list of UTXOs currently owned by this wallet.
`chain` may be a `Blockchain` instance or an equivalent list of blocks. Each
UTXO dict must contain at least:

```python
{"txid": str, "out_idx": int, "value": int, "recipient": str}
```

An output is owned by this wallet if
`output["recipient"] == wallet.get_public_key()`. An output is unspent if no
later transaction in the chain claims it as an input.

The wallet tracks a saved scan head (`wallet.get_head()`). On the first call
the head is `None` and scanning starts from genesis. On subsequent calls,
**only new blocks (those after the saved head) should be processed.** If the
saved head is set but not found in the provided chain, raise `ValueError`.

#### `classify_coins_by_taint(chain, blocklist)` → `dict`

Classify each owned UTXO as tainted or untainted. `chain` may be a `Blockchain`
instance or an equivalent list of blocks. Return:

```python
{"tainted": [<utxo>, ...], "untainted": [<utxo>, ...]}
```

A coin is tainted if any output in its ancestry — found by recursively following inputs back to genesis — was ever paid to an address in `blocklist`.

---

## 6. Micro-Test Suite

`tests/test_micro.py` is provided for your use. It contains 43 self-contained tests that cover the core behavior of both `Miner` and `Wallet`.

### Running the tests

```bash
# Activate your virtual environment first, then:
pytest tests/test_micro.py -v
```

The tests import directly from `wallet.py` and `miner.py` in the project root. No additional configuration is needed.

### What the tests cover

| Class | Tests | What is checked |
|-------|-------|-----------------|
| `TestWalletCreateSaveLoad` | 10 | Key generation, wallet-file format, encryption round-trip, wrong passphrase |
| `TestWalletScanForCoins` | 9 | Coin detection, spent-output removal, UTXO fields, head tracking, incremental scan |
| `TestWalletClassifyByTaint` | 7 | Return structure, empty blocklist, direct and multi-hop taint propagation |
| `TestMinerConstruction` | 3 | Chain initialization, genesis outputs spendable |
| `TestMinerValidateTransaction` | 8 | Valid pass, bad UTXO, bad signature, value mismatch, AML, duplicate inputs |
| `TestMinerAppendBlock` | 6 | Chain growth, prev_hash, spent removal, new outputs, no mutation on failure, double-spend |

### What these tests do NOT cover

- Efficiency / timing. The grading suite includes timing tests that test the efficiency of implemented methods. 
- All edge cases. Passing all 43 tests here is a necessary but not sufficient condition for a full grade.

---

## 7. Deliverables

### Deliverable 1 — Design Document (due April 17)

Submit a short design document (1–2 pages) covering:

- Your chosen data structure for the miner's UTXO set, and why it is appropriate.
- How your wallet stores and updates owned UTXOs between `scan_for_coins` calls.
- Your strategy for making `classify_coins_by_taint` efficient across repeated calls with changing blocklists.

We will provide feedback on the design document before the implementation phase.

### Deliverable 2 — Implementation (due May 1)

Submit your completed `miner.py` and `wallet.py` via Gradescope. An autograder will run the full test suite (which is larger than `test_micro.py`) and report your score. You may resubmit as many times as you like before the deadline — we encourage you to use Gradescope to check your progress incrementally.
