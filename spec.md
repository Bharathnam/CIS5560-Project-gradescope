# CIS 5560 — Blockchain Project Specification

---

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
3. **Building transactions** that spend your coins to pay others.

Because your private key is the only thing that lets you spend your coins, losing it means losing your coins forever. This is why wallet software must support saving the wallet to an encrypted file and loading it back in a new session.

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

### Setup

#### Install Python

This project requires Python 3.10 or later. If you do not have it:

- **macOS / Linux:** We recommend [pyenv](https://github.com/pyenv/pyenv) or downloading directly from [python.org](https://www.python.org/downloads/).
- **Windows:** Download the installer from [python.org](https://www.python.org/downloads/). Make sure "Add Python to PATH" is checked during installation.

Verify your installation:

```bash
python3 --version   # should print 3.10 or higher
```

#### Set up the project environment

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

#### Read the provided files

Before writing any code, read through these files:

| File | Purpose |
|------|---------|
| `crypto_utils.py` | Key generation, public key derivation, signing, verification, KDF, encryption/decryption |
| `chain_utils.py` | Block/transaction parsing and hashing helpers |
| `models.py` | Data model classes: `TransactionContents`, `Block`, `Blockchain`, and domain types |
| `transaction.py` | Your implementation stub for the `Transaction` class |
| `miner.py` | Your implementation stub for the `Miner` class |
| `wallet.py` | Your implementation stub for the `Wallet` class |
| `tests/test_micro.py` | The student-facing test suite |

---

## 2. Overview

### What You Are Building

In this project you will implement three interacting components of a simplified, local blockchain system in Python:

| Component | File | What you implement |
|-----------|------|--------------------|
| **Transaction** | `transaction.py` | Transaction authorization and verification |
| **Miner** | `miner.py` | UTXO tracking, transaction validation, block appending |
| **Wallet** | `wallet.py` | Encrypted key storage, chain scanning, taint classification, transaction construction |

All three files are provided as stubs. Your task is to implement every method marked `raise NotImplementedError`. You are free to add helper methods, attributes, or internal data structures — the only requirement is that the public API (method names and signatures) stays exactly as specified.

You may import from `crypto_utils`, `chain_utils`, `models`, and the Python standard library. **Do not add third-party packages.**

The following files are provided and **must not be modified**:

| File | Purpose |
|------|---------|
| `crypto_utils.py` | Cryptographic primitives (keygen, sign, verify, KDF, AES-GCM) |
| `chain_utils.py` | Block/transaction parsing and hashing helpers |
| `models.py` | Data model classes |

---

### System Architecture

The three components have distinct roles and interact through well-defined interfaces:

**`Transaction`** (`transaction.py`) is the authorization layer. Before any transaction can be submitted to the miner, it must be authorized by the private key owners of the coins being spent. `Transaction` wraps unsigned transaction contents with whatever authorization data your scheme requires. The miner treats this as a black box: it asks `Transaction` whether the authorization is valid and acts on the boolean result.

**`Miner`** (`miner.py`) is the chain authority. It maintains the blockchain and the set of currently unspent outputs (the UTXO set). When a user submits a `Transaction`, the miner validates it against all applicable rules and, if valid, appends it to the chain as a new block.

**`Wallet`** (`wallet.py`) is the user-facing client. It generates and securely stores a keypair, scans the blockchain to discover which coins belong to it, classifies those coins by taint status, and constructs transactions to spend them.

**Data models** (`models.py`) define the shared data structures — `Block`, `Blockchain`, `TransactionContents`, and supporting types — used throughout the system.

**Provided utilities** (`crypto_utils.py`, `chain_utils.py`) give you the low-level building blocks. You do not need to implement any cryptography yourself.

---

### Block and Chain Structure

Our chain follows the general blockchain structure described in §1: an ordered, append-only list of blocks, each linked to its predecessor by a hash. Two simplifications apply to this project:

- **One transaction per block.** Real blockchains batch many transactions into each block. Ours contains exactly one, which keeps the data model simple.
- **No consensus, no networking.** There is a single `Miner` instance that maintains the only copy of the chain. There are no competing miners and no proof-of-work puzzle to solve.

---

### Transactions and UTXOs

Our project uses the UTXO model described in §1. Concretely, a transaction contains:

- **inputs** — references to previously created outputs, each identified by a `prev_txid` (the transaction ID of the prior transaction) and a `prev_out_idx` (the index of the specific output within that transaction).
- **outputs** — new coin allocations, each specifying a `value` (integer) and a `recipient` (a compressed secp256k1 public key).

Transactions themselves do **not** carry authorization data. Authorization is held separately in the `Transaction` wrapper. This clean separation means a transaction's identity — its **txid** — is purely a function of its inputs and outputs, not of how it was authorized.

Output recipients in a transaction do **not** need to be unique. The same recipient may appear in multiple outputs in the same transaction. This is why inputs reference outputs by `(prev_txid, prev_out_idx)` rather than by recipient public key.

The `models.py` file defines:

```python
TxInput(prev_txid: TxID, prev_out_idx: OutIndex)
TxOutput(value: Value, recipient: PublicKey)
TransactionContents(inputs: list[TxInput], outputs: list[TxOutput])
Block(prev_hash: BlockHash | None, transaction: TransactionContents)
Blockchain(blocks: list[Block])
```

Each class provides `to_dict()` / `from_dict()` helpers for JSON serialization. The `chain_utils` hashing functions (`compute_block_hash`, `compute_txid`) accept the typed objects directly. `Blockchain` supports Python indexing and slicing — `chain[i]` returns a `Block`, and `chain[i:]` returns a new `Blockchain` (not a plain list).

The domain wrapper types (`PublicKey`, `SecretKey`, `TxID`, `BlockHash`, `Signature`, `Value`, `OutIndex`) enforce correct sizes at construction time and can be used anywhere their underlying primitive (`str` or `int`) is accepted.

A **transaction identifier** (`txid`) is the SHA-256 hash of the canonical JSON of the transaction, encoded as a 64-character lowercase hex string. `compute_txid(transaction)` from `chain_utils.py` computes this for you.

---

### Implementation Note

The test suite — both the public tests and the private grading tests — builds test chains using `Transaction.authorize_tx()`. If `Transaction` is not yet implemented, the `Miner` and `Wallet` tests will not run correctly regardless of how well those components are otherwise implemented. Keep this dependency in mind as you plan your work.

---

## 3. Threat Model

The grading suite includes adversarial tests. This section describes the adversaries you should defend against. **The threat model carries the security expectations for this project.** When you design each component, ask yourself whether an adversary with the capabilities described below could subvert your implementation.

---

### 3.1 Chain Adversary

This adversary interacts with the miner and the transaction system. Their goal is to manipulate the chain to their advantage.

**Value creation.** The adversary may try to create coins out of nothing — for example, by submitting a transaction whose outputs sum to more than its inputs, or by crafting inputs that reference nonexistent UTXOs.

**Double spending.** The adversary may try to spend the same coin more than once — either within a single transaction or across separate transactions — before the first spend is recorded.

**Unauthorized spending.** The adversary may try to spend coins they do not own. This includes submitting transactions that appear to be authorized but were not actually produced by the legitimate key holder.

**Transaction tampering.** The adversary may intercept a legitimately authorized transaction and attempt to alter its contents — changing the recipients, amounts, or inputs — before it reaches the miner, hoping the authorization check still passes.

**Replay and substitution.** The adversary may attempt to take an authorization produced for one transaction and reuse it for a different transaction.

**Denial of service via expensive validation.** The adversary may submit transactions that, if your implementation is naively designed, force the miner to perform unnecessarily expensive work — for example, by exploiting inefficient UTXO lookups. Think carefully about the data structures you choose and their worst-case behavior.

---

### 3.2 Wallet Adversary

This adversary's goal is to compromise wallet contents or otherwise exploit weak wallet design.

**Offline key extraction.** The adversary may obtain a copy of a saved wallet file. If the file is not properly encrypted, they can recover the private key and spend the wallet owner's coins.

**Passphrase bypass.** The adversary may try to use the wallet file with an incorrect passphrase. Your encryption scheme must make it infeasible to decrypt the file without knowing the correct passphrase, and must detect and reject decryption attempts with a wrong passphrase rather than silently producing garbage.

**Weak randomness and key reuse.** The adversary may look for patterns in how wallet files are generated — for example, if the same encryption parameters are reused across saves, ciphertext analysis may leak information. Each save must be independently randomized.

**What the wallet adversary cannot do.** The wallet's job is to scan the blockchain, classify coins, and construct transactions — it does not participate in block validation. The wallet may assume that the chain it is given is internally valid (all transactions are properly authorized, hashes are correct, etc.). Checking chain validity is the miner's responsibility.

---

## 4. Function and File Responsibilities

This section describes what you are responsible for implementing in each file. It explains the **interface and correctness-level behavior** of each component. How you design the internals — data structures, signing schemes, encryption formats — is up to you. The threat model in §3 carries the security expectations.

---

### 4.1 `transaction.py` — `Transaction`

The `Transaction` class wraps a `TransactionContents` with whatever authorization data your scheme requires. It has two methods to implement.

The `Transaction.__init__` stores the `TransactionContents` in `self.transaction`. You may add any additional attributes your authorization scheme needs.

---

#### `Transaction.authorize_tx(transaction, secret_keys)` *(class method)*

```python
@classmethod
def authorize_tx(cls, transaction: TransactionContents, secret_keys: list[SecretKey]) -> Transaction:
```

Given a `TransactionContents` and a list of secret keys (one per input, in input order), produce a `Transaction` that is authorized by those keys. Returns the resulting `Transaction`.

You decide what authorization data to compute, how to compute it, and how to store it in the returned object.

---

#### `Transaction.check_authorization(input_owners)` → `bool`

```python
def check_authorization(self, input_owners: list[PublicKey]) -> bool:
```

Given a list of public keys (one per input, in input order), return `True` if `self`'s authorization data is valid for those owners and for `self.transaction`. Return `False` for any failure — mismatched counts, invalid data, wrong keys — and **never raise an exception**.

The miner calls this method as a black box. It passes the public keys of the UTXO owners and trusts the result. Whether the authorization check provides genuine security is entirely determined by your design.

`crypto_utils.py` provides `sign(secret_key_hex, message_bytes)` and `verify(public_key_hex, message_bytes, signature_hex)`. Both take `message_bytes: bytes`. `chain_utils.py` provides utilities for computing canonical hashes of transactions and blocks. Read the docstrings in both files carefully. Note that `compute_txid()` returns a hex string, not raw bytes — if you use it as signing input you will need to encode it first (e.g. `.encode("utf-8")` or `bytes.fromhex(...)`); either is fine as long as `authorize_tx` and `check_authorization` use the same encoding.

---

### 4.2 `miner.py` — `Miner`

The `Miner` class maintains the blockchain and the UTXO set. It validates and appends transactions.

```python
class Miner:
    chain: Blockchain   # Blocks from genesis (index 0) to tip
```

---

#### `Miner.__init__(genesis_block)`

```python
def __init__(self, genesis_block: Block) -> None:
```

Initialize the miner from a genesis block. After construction, `self.chain` must be a `Blockchain` containing exactly the genesis block, and the genesis transaction's outputs must be immediately available as spendable UTXOs.

You must choose a data structure to track unspent outputs. **Include a short comment in your code** explaining what you chose and why it is appropriate for the operations the miner needs to perform. Consider both the lookup and update paths, and think carefully about worst-case performance — the grading suite includes efficiency tests.

---

#### `Miner.validate_transaction(signed_tx, blocklist)`

```python
def validate_transaction(self, signed_tx: Transaction, blocklist: set[PublicKey]) -> None:
```

Validate a `Transaction` against the current UTXO state. Raise `ValueError` (with a descriptive message) if any validation rule is violated; return `None` implicitly if the transaction is valid.

The miner enforces the following rules on every submitted transaction:

1. **No duplicate inputs** — the same output cannot be referenced more than once within a single transaction.
2. **All inputs exist** — every referenced `(prev_txid, prev_out_idx)` pair must be a currently unspent output.
3. **Value conservation** — the sum of output values must equal the sum of input values.
4. **AML compliance** — no output may pay to an address in `blocklist`.
5. **Transaction authorization** — the transaction must be authorized by the rightful owners of all inputs, verified by calling `signed_tx.check_authorization(input_owners)` where `input_owners` is the list of public keys of the UTXO owners in input order.

---

#### `Miner.append_block(signed_tx, blocklist=None)`

```python
def append_block(self, signed_tx: Transaction, blocklist: set[PublicKey] | None = None) -> None:
```

Validate the signed transaction, then append it to `self.chain` as a new block. The new block's `prev_hash` must equal `compute_block_hash(self.chain[-1])`. Only the `TransactionContents` is stored in the block — authorization data is not persisted to the chain.

If `blocklist` is `None`, treat it as an empty set — no AML check is performed.

If validation fails, raise `ValueError` and leave the chain and UTXO state entirely unchanged.

---

### 4.3 `wallet.py` — `Wallet`

The `Wallet` class stores a secp256k1 keypair, scans the blockchain, and interacts with the miner on the user's behalf.

The following methods are **already implemented** in the stub and must not be modified: `__init__`, `get_secret_key`, `get_public_key`. Your task is to implement the methods below.

**Wallet assumptions.** Your wallet may assume that any `Blockchain` it receives is internally valid — every block links correctly to its predecessor, every transaction is properly authorized, and UTXO references are consistent. You do not need to validate the chain.

**Chain continuity.** `scan_for_coins` may be called more than once as the chain grows. On each call after the first, the provided chain must be an extension of the chain previously processed — that is, the new chain must be the old chain with zero or more additional blocks appended at the end; the previously seen blocks must still be there, unchanged, at the beginning. If the provided chain is not an extension of the previously processed chain, raise `ValueError`. Raising on a non-extension protects the wallet from accidentally mixing state from incompatible chains.

**Calling convention.** `scan_for_coins` will always be called before `classify_coins_by_taint` or `create_transaction`. You may rely on this ordering.

**Efficiency.** The grading suite tests that repeated calls do not redo work unnecessarily. `scan_for_coins` must process only new blocks on subsequent calls, not rescan the entire chain from genesis. `classify_coins_by_taint` must carry forward taint state between calls and avoid re-examining coins whose status has not changed.

---

#### `Wallet.create()` *(class method)*

```python
@classmethod
def create(cls) -> Wallet:
```

Generate a fresh secp256k1 keypair and return a new `Wallet` instance. Use `keygen()` from `crypto_utils`.

---

#### `Wallet.save(passphrase)` → `dict`

```python
def save(self, passphrase: str) -> dict:
```

Encrypt the wallet's key material with the given passphrase and return a wallet-file dict. The encrypted data must contain enough information to fully reconstruct the wallet in a new session. A natural choice is to encrypt a JSON object containing at least the secret key; the public key can be re-derived from the secret key using `derive_public_key()` from `crypto_utils`, or you may store it explicitly. Whatever format you choose, `load()` must be able to reconstruct the keypair from it.

The returned dict must match this format exactly:

```json
{
    "version":    1,
    "kdf":        "scrypt",
    "kdf_params": {"n": 16384, "r": 8, "p": 1},
    "salt":       "<16-byte random value, hex-encoded>",
    "nonce":      "<12-byte nonce, hex-encoded>",
    "ciphertext": "<AES-GCM ciphertext with 16-byte tag appended, hex-encoded>"
}
```

Use `kdf()` from `crypto_utils` to derive a 32-byte key from the passphrase and salt. Use `aes_encrypt()` to encrypt. Each call to `save()` must use a freshly generated random salt so that two saves of the same wallet produce different ciphertexts.

---

#### `Wallet.load(wallet_file, passphrase)` *(class method)*

```python
@classmethod
def load(cls, wallet_file: dict, passphrase: str) -> Wallet:
```

Decrypt a wallet-file dict and return the reconstructed `Wallet`. Raise `ValueError` if the passphrase is incorrect or the file is malformed.

---

#### `Wallet.scan_for_coins(chain)` → `list[dict]`

```python
def scan_for_coins(self, chain: Blockchain) -> list[dict]:
```

Scan the blockchain and return the list of UTXOs currently owned by this wallet. `chain` is a `Blockchain` with genesis at index 0. Each returned UTXO dict must contain at least:

```python
{"txid": str, "out_idx": int, "value": int, "recipient": str}
```

An output is owned by this wallet if `output.recipient == self.get_public_key()`. An output is unspent if no later transaction in the chain claims it as an input.

**Repeated calls.** `scan_for_coins` may be called more than once as the chain grows. Each call must return the complete current UTXO set — not just the newly discovered outputs. If the provided chain is empty, return an empty list. On the first non-empty call, scan from genesis. On subsequent calls, if the provided chain is not an extension of the previously processed chain, raise `ValueError`. Be sure to consider your designs efficiency behavior when repeatedly called on a growing chain.

---

#### `Wallet.classify_coins_by_taint(chain, blocklist)` → `dict`

```python
def classify_coins_by_taint(self, chain: Blockchain, blocklist: set[PublicKey]) -> dict:
```

Classify each UTXO owned by this wallet as tainted or untainted given the blocklist. Return:

```python
{"tainted": [<utxo>, ...], "untainted": [<utxo>, ...]}
```

A UTXO is **tainted** if any output anywhere in its ancestry — found by recursively following inputs back through the chain to genesis — was ever paid to an address in `blocklist`.

Efficiency matters here. The grading suite tests that repeated calls with the same or changing blocklist avoid redundant traversal work. Think carefully about what taint state you can carry forward between calls.

---

#### `Wallet.create_transaction(recipients, values)` → `Transaction`

```python
def create_transaction(self, recipients: list[PublicKey], values: list[int]) -> Transaction:
```

Construct and authorize a transaction that pays each recipient the corresponding value, funded from this wallet's currently known UTXOs.

`scan_for_coins` will always be called before this method, so the wallet's UTXO set is up to date. If the wallet's available balance is insufficient to cover the total requested value, raise `ValueError`. When inputs exceed the total payment, include a change output back to this wallet for the difference. Return a fully authorized `Transaction`.

---

## 5. Testing Structure

### Public Test Suite — `tests/test_micro.py`

`tests/test_micro.py` is the student-facing test suite. It covers the major correctness behaviors of all three components:

- **Transaction:** authorization round-trips, rejection of wrong keys, rejection of mismatched input counts.
- **Miner:** chain initialization, UTXO availability, validation rules, block appending, spent-output removal, atomicity on failure.
- **Wallet:** key generation, save/load round-trips, encrypted format requirements, coin detection, spent-output removal, repeated-call correctness on chain extensions, non-extension rejection, taint classification, transaction construction.

Run the tests with:

```bash
pytest tests/test_micro.py -v
```

### Private Grading Tests

Beyond `test_micro.py`, the Gradescope autograder runs a larger private test suite. The private tests check:

- **Security properties of your authorization scheme.** For example, whether your authorization actually binds the transaction contents, or whether an adversary could substitute inputs or outputs after authorization.
- **Efficiency.** Whether your UTXO lookup is fast enough to handle large UTXO sets, whether incremental scanning processes only new blocks, and whether taint classification avoids redundant traversal across repeated calls.
- **Additional correctness edge cases** beyond what `test_micro.py` covers.

**Passing all public tests is necessary but not sufficient for a full grade.** A correct-looking implementation that is insecure or inefficient will not receive full credit. Use the public tests as an integration and correctness baseline, not as a complete characterization of the grading criteria.

---

## 6. Deliverables and Dates

### Deliverable 1 — Design Document (due April 17)

Submit a short design document (1–2 pages) covering:

- **Authorization scheme:** What data does an authorization cover, how is it produced, and how is it verified? Why does your scheme resist the relevant attacks described in the threat model?
- **Miner UTXO data structure:** Your chosen data structure for tracking unspent outputs, and why it is appropriate. Discuss efficiency and worst-case behavior.
- **Wallet state management:** How your wallet stores and updates the set of owned UTXOs between `scan_for_coins` calls, and your strategy for making `classify_coins_by_taint` efficient across repeated calls with a changing blocklist.

We will provide feedback on the design document before the implementation deadline.

### Deliverable 2 — Implementation (due May 1)

Submit your completed `transaction.py`, `miner.py`, and `wallet.py` via Gradescope. An autograder will run the full test suite and report your score. You may resubmit as many times as you like before the deadline — use Gradescope to check your progress incrementally.
