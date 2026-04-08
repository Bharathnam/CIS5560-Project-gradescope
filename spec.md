# CIS 5560 — Blockchain Project Specification

## 1. Preliminaries

This section gives you the conceptual background you need before diving into the project. None of it assumes prior experience with blockchains or cryptography.

> **Want to go deeper?** [Learn Me A Bitcoin](https://learnmeabitcoin.com/) is an excellent free resource that covers all of the concepts below — both a non-technical beginner's guide and a technical deep-dive for programmers.

---

### What is a Blockchain?

A **blockchain** is a data structure that stores a list of records in a way that makes tampering detectable. Think of it as a ledger — a running log of events — where each entry is cryptographically linked to the one before it.

Each record in the list is called a **block**. A block contains some data (in a cryptocurrency context, usually a transaction) and a **hash** of the previous block. A hash is a fixed-length fingerprint computed from a piece of data: the same input always produces the same fingerprint, but even a tiny change to the input produces a completely different one. By embedding the previous block's hash in the current block, every block is chained to every block before it. If someone tries to alter an old block, its hash changes — which breaks the link to the next block, and to every block after that. This makes the history tamper-evident without requiring a trusted central authority.

The very first block has no predecessor, so its "previous hash" is simply `null`. This block is called the **genesis block**.

In a real-world system like Bitcoin, many computers each maintain their own copy of the chain and must agree on which chain is the "true" one. This agreement mechanism is called a **consensus protocol**. Our project does not use one — there is a single authoritative chain and a single miner maintaining it.

---

### What is a Coin?

In a blockchain-based currency, a **coin** (or more precisely, a coin output) is a record that says: *"some amount of value belongs to this address."* Coins are not physical objects or even stored as a balance somewhere. They are entries in the ledger that have been created (as an output of some past transaction) and not yet consumed (spent as an input to a later transaction).

The quantity of a coin is its **value** — an integer in our system. A coin is always associated with a **recipient**, which is a public key that identifies who owns it.

---

### What is a Miner?

In a blockchain system, a **miner** is responsible for:

1. Receiving proposed transactions from users.
2. **Validating** those transactions — checking that the sender owns the coins they are trying to spend, that no coins are created from thin air, and that no rules are violated.
3. **Appending** valid transactions to the chain as new blocks.

In a real network, many miners compete to add the next block (in proof-of-work systems, by solving a computational puzzle). The winner earns a reward. In our project, there is no competition and no reward — just a single miner that validates and appends.

---

### What is a Wallet?

A **wallet** is the user-facing component of a blockchain system. Its core responsibilities are:

1. **Generating and storing a keypair** — a private key (kept secret) and a corresponding public key (shared as your address). The public key is how others send coins to you; the private key is how you prove you own them.
2. **Scanning the blockchain** to find which outputs belong to you and which are still unspent.

Because your private key is the only thing that lets you spend your coins, losing it means losing your coins forever. This is why wallet software must support:
- **Saving** the wallet to a file so it can be recovered later.
- **Encrypting** that file with a passphrase so that anyone who obtains the file cannot use your key without knowing the passphrase.
- **Loading** from a saved file to restore the wallet in a new session.

---

### ECDSA and secp256k1

Our project uses the same cryptographic primitives as Bitcoin.

**ECDSA (Elliptic Curve Digital Signature Algorithm)** is a method for creating and verifying digital signatures. A digital signature lets you prove — without revealing your private key — that you authorized a particular message. Anyone with your public key can verify the signature. In our system, signatures are used to prove that the person spending a coin is its rightful owner.

**secp256k1** is the specific elliptic curve that defines the mathematical group used by ECDSA in Bitcoin (and in our project). You do not need to understand the underlying math. What matters practically:

- The **private key** is a 32-byte secret number. It is used to create signatures.
- The **public key** is a 33-byte value (in "compressed" form) derived from the private key. It is used to verify signatures and serves as your on-chain address.
- Given a public key, it is computationally infeasible to recover the private key.

The provided `crypto_utils.py` abstracts all of this for you with `keygen()`, `derive_public_key()`, `sign()`, and `verify()`. **Read the docstrings in that file carefully** — they describe the exact input and output formats for every function.

---

### The UTXO Model

The **UTXO model** (Unspent Transaction Output model) is the bookkeeping approach used by Bitcoin and by our project. Rather than maintaining per-user balances, the ledger tracks individual coin outputs and whether each one has been spent.

Here is the intuition: when Alice sends 5 coins to Bob, the system does not subtract 5 from Alice's balance and add 5 to Bob's. Instead, it creates a *new output* that says "5 coins belong to Bob," and marks Alice's old output as consumed. Bob's "balance" is simply the sum of all outputs currently addressed to him that have not yet been spent.

A coin output that has not yet been consumed is called a **UTXO** (Unspent Transaction Output). The set of all UTXOs at any moment represents the total value in circulation. Every transaction:
- **Consumes** one or more existing UTXOs as inputs (proving ownership with signatures).
- **Creates** one or more new UTXOs as outputs (assigning value to recipients).
- Must be **value-preserving**: the total value in equals the total value out.

The only exception is the **genesis transaction** — the very first transaction, which creates coins from nothing. Every coin in the system is ultimately traceable back to a genesis output.

---

### Anti-Money Laundering (AML)

AML is the practice of preventing proceeds from illegal activity from circulating freely. In this system, a **blocklist** is a set of public key addresses associated with sanctioned entities.

The system enforces AML at two levels:

1. **Miner-side (preventive):** The miner refuses to include any transaction that pays an output to a blocklisted address. This stops new tainted funds from entering circulation.

2. **Wallet-side (analytical):** Even if tainted funds already exist on the chain, a wallet owner may want to know whether any of their own coins can be traced back to a blocklisted address. A coin is **tainted** if any output anywhere in its full ancestry (following transaction inputs recursively back to genesis) was ever paid to a blocklisted address.

---

## 2. Overview

In this project you will implement three components of a simplified, local blockchain system in Python, in three phases:

| Phase | File | What you implement |
|-------|------|--------------------|
| **Phase 1** | `signed_transaction.py` | Transaction signing and signature verification |
| **Phase 2** | `miner.py` | UTXO tracking, transaction validation, block appending |
| **Phase 3** | `wallet.py` | Encrypted key storage, incremental chain scanning, taint classification |

All three files are provided as stubs. Your task is to implement every method marked `raise NotImplementedError`. You are free to add any helper methods, attributes, or internal data structures you need — the only requirement is that the public API (method names and arguments) stays exactly as specified.

You may import from `crypto_utils`, `chain_utils`, `models`, and the Python standard library. **Do not add third-party packages.**

The following files are provided and must not be modified:

| File | Purpose |
|------|---------|
| `crypto_utils.py` | Key generation, public key derivation, signing, verification, KDF, AES encryption/decryption |
| `chain_utils.py` | Block/transaction parsing and hashing helpers |
| `models.py` | Data model classes: `Transaction`, `Block`, `Blockchain` |

---

## 3. Project Model

This section describes how our simplified blockchain system works.

### Block and Chain Structure

Our chain follows the general blockchain structure described in the Preliminaries: an ordered, append-only list of blocks, each linked to its predecessor by a hash. Two simplifications apply to our project:

- **One transaction per block.** Real blockchains batch many transactions into each block. Ours contains exactly one, which keeps the data model simple without changing any of the fundamental concepts.
- **No consensus, no networking.** There is a single `Miner` instance that maintains the only copy of the chain. There are no competing miners, no forks, and no proof-of-work puzzle to solve.

### Transactions and UTXOs

Our project uses the UTXO model described in §1. Concretely, a transaction contains:

- **inputs** — references to previously created outputs, each identified by a `prev_txid` (the transaction ID of the prior transaction) and a `prev_out_idx` (the index of the specific output within that transaction).
- **outputs** — new coin allocations, each specifying a `value` (integer) and a `recipient` (a compressed secp256k1 public key).

Transactions themselves do **not** carry any signature data. Signatures are held separately in a `SignedTransaction` wrapper (see Phase 1). This clean separation means a transaction's identity — its **txid** — is purely a function of its inputs and outputs, not of who signed it or how.

Output recipients in a transaction do **not** need to be unique. The same recipient may appear in multiple outputs in the same transaction. This is why inputs reference outputs by `(prev_txid, prev_out_idx)` rather than by recipient public key.

The provided `models.py` defines:

```python
TxInput(prev_txid: str, prev_out_idx: int)
TxOutput(value: int, recipient: str)
Transaction(inputs: list[TxInput], outputs: list[TxOutput])
Block(prev_hash: str | None, transaction: Transaction)
Blockchain(blocks: list[Block])
```

Each class provides `to_dict()` / `from_dict()` helpers for JSON serialization. The `chain_utils` hashing functions (`compute_block_hash`, `compute_txid`) accept the typed objects directly — you do not need to call `to_dict()` yourself.

### Transaction Identifiers

A **transaction identifier** (`txid`) is the SHA-256 hash of the canonical JSON of the transaction, encoded as a 64-character lowercase hex string. `compute_txid(transaction)` from `chain_utils.py` computes this for you — pass a `Transaction` object directly.

### Signatures and SignedTransaction

Because transactions do not carry signatures, a `SignedTransaction` object is the unit that gets submitted to the miner for validation. It bundles:

- the **transaction** (the unsigned data)
- **signatures** — a list with one entry per input

How signatures are produced and verified is **up to you** — it is the core design challenge of Phase 1. The miner treats signature verification as a black box: it never inspects signature internals. It only calls `check_signature()` and acts on the boolean result.

### UTXO Validation Rules

The miner enforces these rules on every submitted `SignedTransaction`:

1. **No duplicate inputs** — the same output cannot be spent twice within a single transaction.
2. **All inputs exist** — every referenced `(prev_txid, prev_out_idx)` pair must currently be an unspent output.
3. **Value conservation** — the sum of output values must equal the sum of input values.
4. **AML compliance** — no output may pay to an address in the blocklist.
5. **Transaction authorization** — the transaction must be authorized by the rightful owners of the inputs. The miner enforces this as a black box by calling `signed_tx.check_signature(input_owners)`, where `input_owners` is the list of public keys of the UTXO owners (in input order). Whether this check provides genuine security depends entirely on your Phase 1 signing scheme — consider carefully what your signatures need to cover.

The **genesis transaction** is special: it has no inputs and creates coins from nothing. It is never validated — it is trusted as the starting point of the chain.

---

## 4. Getting Started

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
| `crypto_utils.py` | Key generation, public key derivation, signing, verification, KDF, encryption/decryption |
| `chain_utils.py` | Block/transaction parsing, hashing helpers |
| `models.py` | Data model classes: `Transaction`, `Block`, `Blockchain` |
| `signed_transaction.py` | Your Phase 1 stub — implement this first |
| `miner.py` | Your Phase 2 stub — implement this second |
| `wallet.py` | Your Phase 3 stub — implement this third |
| `tests/test_micro.py` | The student-facing test suite (see §8) |

---

## 5. Phase 1 — SignedTransaction

### Goal

Before the miner can validate or append transactions, there must be a reliable way to prove ownership: a user must be able to **sign** a transaction, and the miner must be able to **verify** that signature without knowing anything about how it was produced.

This is the purpose of `SignedTransaction`. It is a simple wrapper:

```
SignedTransaction
  ├── transaction   (a Transaction object — the unsigned transaction data)
  └── signatures    (a list with one entry per input)
```

**Your task is to design the signing scheme.** You choose what the signatures contain, how they are produced, and how they are verified. To complete this phase, the only requirements are:

- `signtx` must produce signatures that `check_signature` will accept.
- `check_signature` must return `False` for any signature that was not produced by the legitimate owner of the UTXO being spent.

### The `SignedTransaction` class

Implement both methods in `signed_transaction.py`.

#### `signtx(transaction, secret_keys)` *(class method)*

Sign a transaction and return a `SignedTransaction`.

```python
@classmethod
def signtx(cls, transaction: Transaction, secret_keys: list[str]) -> SignedTransaction:
    ...
```

- `transaction` — a `Transaction` object whose inputs do **not** contain any signature data.
- `secret_keys` — a list of hex-encoded private keys, **one per input**, in the same order as `transaction.inputs`.
- Returns a `SignedTransaction` with `self.signatures` populated.

You may use `sign()` and `verify()` from `crypto_utils`, any hashing or serialization utilities from `chain_utils`, or anything else from the standard library.

#### `check_signature(input_owners)` → `bool`

Verify whether `self.signatures` are valid for `self.transaction`.

```python
def check_signature(self, input_owners: list[str]) -> bool:
    ...
```

- `input_owners` — a list of hex-encoded public keys, **one per input**, in the same order as `self.transaction.inputs`. These are the public keys of whoever owned each UTXO being spent.
- Returns `True` if all signatures are valid; `False` otherwise. Must never raise an exception.

### Hints

`crypto_utils.py` provides `sign(secret_key_hex, message_bytes)` and `verify(public_key_hex, message_bytes, signature_hex)`. Both functions take `message_bytes: bytes` — a raw byte string, not a Python string. You can convert any string to bytes using `.encode('utf-8')`. Think carefully about what bytes your signatures should cover and why, keeping the security requirements above in mind. `chain_utils.py` provides utilities for computing canonical hashes of transactions and blocks. Read the docstrings in both files — they describe the exact input/output formats.

---

## 6. Phase 2 — Miner

### What the miner does

The `Miner` class maintains the blockchain and a set of unspent outputs. It validates incoming `SignedTransaction`s against both the UTXO set and an AML blocklist, and appends valid transactions as new blocks.

### Methods to implement

#### `__init__(genesis_block)`

Initialize the miner from a `Block` object. After construction, `self.chain` must be a `Blockchain` containing exactly the genesis block, and the genesis transaction's outputs must immediately be available as spendable UTXOs.

You must choose a data structure to track unspent outputs. **Include a short comment in your code** explaining what you chose and why it is appropriate. Consider what operations this data structure needs to support efficiently, and think carefully about worst-case performance.

#### `validate_transaction(signed_tx, blocklist)`

Check a `SignedTransaction` against the current UTXO state. Raise `ValueError` (with a descriptive message) if any of the following hold:

1. **No duplicate inputs** — the same output cannot be spent twice within a single transaction.
2. **All inputs exist** — every referenced `(prev_txid, prev_out_idx)` pair must be an unspent output.
3. **Value conservation** — the sum of output values must equal the sum of input values.
4. **AML compliance** — no output may pay to an address in `blocklist`.
5. **Transaction authorization** — the transaction must be authorized by the rightful owners of all inputs. The miner enforces this as a black box by calling `signed_tx.check_signature(input_owners)`. Whether this check provides genuine security depends on your Phase 1 signing scheme — consider carefully what your signatures need to cover.

Return `None` (implicitly) if all checks pass.

#### `append_block(signed_tx, blocklist=None)`

Validate the signed transaction, then append it to the chain as a new block. The new block's `prev_hash` must equal `compute_block_hash(self.chain[-1])`. Only the transaction is stored in the block — signatures are not persisted to the chain. If validation fails, the chain and UTXO state must remain entirely unchanged.

---

## 7. Phase 3 — Wallet

### What the wallet does

The `Wallet` class stores a secp256k1 keypair, scans the blockchain to find outputs owned by this wallet, and classifies those outputs by their taint status.

Like `Miner`, wallet grading is contract-based: tests call public methods and validate behavior. Tests must not rely on internal attribute names or data structure choices.

### Methods to implement

The following methods are already provided in the stub and do **not** need to be implemented: `__init__`, `get_secret_key`, `get_public_key`, `get_head`. Your task is to implement the four methods below.

#### `create()` *(class method)*

Generate a fresh keypair and return a new `Wallet` instance.

#### `save(passphrase)` → `dict`

Encrypt the wallet's key material and return a wallet-file dict. The ciphertext must contain enough information to fully reconstruct the wallet — both the private key and the public key. The format is:

```json
{
    "version":    1,
    "kdf":        "scrypt",
    "kdf_params": {"n": 16384, "r": 8, "p": 1},
    "salt":       "<16-byte hex>",
    "nonce":      "<12-byte hex>",
    "ciphertext": "<AES-GCM ciphertext + 16-byte tag, hex>"
}
```

Use `kdf()` from `crypto_utils` to derive a 32-byte AES-256 key from the passphrase and salt. Use `aes_encrypt()` to encrypt. **Each `save()` call must generate a fresh random salt** so that two saves with the same passphrase produce different ciphertexts.

#### `load(wallet_file, passphrase)` *(class method)*

Decrypt a wallet-file dict and return the reconstructed `Wallet`. Raise `ValueError` if the passphrase is wrong or the file is malformed.

#### `scan_for_coins(chain)` → `list[dict]`

Scan the blockchain and return the list of UTXOs currently owned by this wallet. `chain` is a `Blockchain` (genesis first). Each UTXO dict must contain at least:

```python
{"txid": str, "out_idx": int, "value": int, "recipient": str}
```

An output is owned by this wallet if `output.recipient == wallet.get_public_key()`. An output is unspent if no later transaction in the chain claims it as an input.

The wallet tracks a saved scan head (`wallet.get_head()`). On the first call the head is `None` and scanning starts from genesis. On subsequent calls, **only new blocks (those after the saved head) should be processed.** If the saved head is set but not found in the provided chain, raise `ValueError`. Think carefully about how your implementation locates the saved head and resumes scanning — efficiency is an important consideration and will be tested in the grading suite.

#### `classify_coins_by_taint(chain, blocklist)` → `dict`

Classify each owned UTXO as tainted or untainted. Return:

```python
{"tainted": [<utxo>, ...], "untainted": [<utxo>, ...]}
```

A coin is tainted if any output in its ancestry — found by recursively following inputs back to genesis — was ever paid to an address in `blocklist`. `chain` is a `Blockchain` (genesis first).

Classification efficiency is an important consideration and will be tested in the grading suite. Think carefully about how repeated calls with the same or changing blocklist can avoid redundant work.

---

## 8. Test Suite

`tests/test_micro.py` is provided for your use. It is structured to match the three phases of the project.

### Running the tests

```bash
# Activate your virtual environment first, then:
pytest tests/test_micro.py -v
```

The tests import directly from `signed_transaction.py`, `wallet.py`, and `miner.py` in the project root. No additional configuration is needed.

### Phase 1 tests — SignedTransaction

Run these first. They confirm your signing scheme is correct before you proceed to the miner.

| Test class | What is checked |
|------------|-----------------|
| `TestSignedTransaction` | `signtx` returns a `SignedTransaction`; `check_signature` accepts valid signatures; `check_signature` rejects corrupted signatures, wrong public key, and empty signature lists |

### Phase 2 tests — Miner

These tests build chains using your own `SignedTransaction.signtx()`, then validate them with the `Miner`. They will fail until Phase 1 is complete.

| Test class | What is checked |
|------------|-----------------|
| `TestMinerConstruction` | Chain initialization; genesis outputs are spendable |
| `TestMinerValidateTransaction` | Valid pass; nonexistent UTXO; bad signature; value mismatch; AML; duplicate inputs; wrong signer |
| `TestMinerAppendBlock` | Chain growth; `prev_hash` correctness; spent removal; new outputs spendable; no mutation on failure; double-spend |

### Phase 3 tests — Wallet

These tests also use your `SignedTransaction.signtx()` to build the test chains.

| Test class | What is checked |
|------------|-----------------|
| `TestWalletCreateSaveLoad` | Key generation; wallet-file format; encryption round-trip; wrong passphrase |
| `TestWalletScanForCoins` | Coin detection; spent-output removal; UTXO fields; head tracking; incremental scan |
| `TestWalletClassifyByTaint` | Return structure; empty blocklist; direct and multi-hop taint propagation |

### What these tests do NOT cover

- **Efficiency / timing.** The grading suite includes timing tests that verify your UTXO lookup is O(1) or O(log n), your incremental wallet scan is O(diff), and your taint classification skips traversal when no re-classification is needed.
- **Security of your signing scheme.** The grading suite includes adversarial tests that check whether your signing scheme actually binds the transaction contents (input substitution, output substitution). These are not in the public tests.
- **All edge cases.** Passing all tests here is a necessary but not sufficient condition for a full grade.

---

## 9. Deliverables

### Deliverable 1 — Design Document (due April 17)

Submit a short design document (1–2 pages) covering:

- **Phase 1:** Your signing scheme — what data does a signature cover, how is it produced, and how is it verified? Why does your scheme resist input and output substitution attacks?
- **Phase 2:** Your chosen data structure for the miner's UTXO set, and why it is appropriate. Consider efficiency and worst-case behavior.
- **Phase 3:** How your wallet stores and updates owned UTXOs between `scan_for_coins` calls, and your strategy for making `classify_coins_by_taint` efficient across repeated calls with a changing blocklist.

We will provide feedback on the design document before the implementation phase.

### Deliverable 2 — Implementation (due May 1)

Submit your completed `signed_transaction.py`, `miner.py`, and `wallet.py` via Gradescope. An autograder will run the full test suite (which is larger than `test_micro.py`) and report your score. You may resubmit as many times as you like before the deadline — we encourage you to use Gradescope to check your progress incrementally.

> **Recommended order:** implement and test Phase 1 before starting Phase 2. The miner tests use your own `signtx()` to build test chains, so a broken or missing `SignedTransaction` will cause all miner and wallet tests to fail — even if your miner logic is otherwise correct.
