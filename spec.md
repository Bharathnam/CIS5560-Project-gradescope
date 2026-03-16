# CIS 5560 Project Spec

## High-level summary
You will implement two components that operate over a simplified UTXO-based blockchain: a **wallet client** and a **miner**.

- The **wallet** stores an encrypted private key, scans the chain to find coins, and performs retroactive AML "taint" classification.
- The **miner** validates transactions, maintains a **UTXO set** (the current set of spendable coins), enforces an AML blocklist rule, and appends blocks.

To keep scope manageable:
- **No networking** (everything runs locally against chain files).
- **Exactly one transaction per block**.
- **Python 3.10+** is the implementation language.

---

# 1) Project overview

## 1.1 The blockchain
In this project, a blockchain is simply an **append-only log** of blocks:

`B0 -> B1 -> B2 -> ...`

Each block contains exactly one transaction and includes the **hash of the previous block**. There is no consensus, no forks, no re-orgs: the chain is a single authoritative history.

## 1.2 Coins and the UTXO model
We do **not** use account balances. Instead, we use the **UTXO model**:

- A **coin** is a **transaction output** that says: "`value` units belong to `recipient`."
- If an output has not been spent yet, it is a **UTXO** (Unspent Transaction Output).
- The miner maintains the **UTXO set**: the set of all outputs that currently exist and are spendable.

## 1.3 Transactions
A transaction has two parts:

- **Inputs:** "Which old coins am I spending?"
  Each input points to a previous output using a pointer `(prev_txid, prev_out_idx)`.

- **Outputs:** "Which new coins am I creating?"
  Each output specifies a `value` and a `recipient` address.

A typical payment transaction creates:
- one output paying the recipient, and
- one output returning "change" to the sender.

## 1.4 Ownership
Each output is "locked" to a recipient address. To spend an output, the spender must prove they own the corresponding secret key.

This is done by attaching a **digital signature** to each input, which the miner verifies.

**Key idea:** signatures enforce ownership: you cannot spend someone else's coins.

## 1.5 What makes a transaction valid (miner viewpoint)
The miner treats the UTXO set as the authoritative set of currently spendable coins. A transaction is valid if it answers "yes" to three core questions:

1. **Are you spending real coins?**
   Every input must refer to an existing, currently-unspent UTXO.

2. **Are you allowed to spend them?**
   You must prove ownership via a valid signature for each input.

3. **Are you conserving value?**
   You cannot create money: total value in equals total value out (we omit fees).

On top of that, we add **AML**: the miner rejects transactions that violate a simple blocklist rule.

## 1.6 AML
**AML** stands for **Anti–Money Laundering**. In the real world, AML systems try to reduce illicit financial flows by tracking "bad actors" and flagging or restricting funds connected to them.

In this project, AML is a deliberately simplified policy layer that sits **on top of** normal transaction validity:

- We are given a **blocklist** of addresses (public keys) that are considered "bad."
- The **miner** enforces a simple rule: it **rejects any transaction that creates an output paying to a blocklisted address**.
- The **wallet** performs **retroactive AML ("taint")**: even if a coin is currently owned by the wallet, the wallet traces the coin's history backward through the chain. If any ancestor output in that history was paid to a blocklisted address, the wallet marks the coin **tainted**; otherwise **untainted**.

**Intuition:** Miner-side AML prevents new direct payments to known bad addresses. Wallet-side retroactive AML helps you understand whether coins you received are "connected" to a blocklisted address in their history.

## 1.7 State updates
When a valid transaction is appended in a new block:

- The coins it spends are removed from the **UTXO set**.
- The new outputs it creates are added to the **UTXO set** as new UTXOs.

Because there is one transaction per block, each block is one clean state transition.

## 1.8 The role of the wallet
The wallet is **not** a miner. It does:

- **Key management:** generate and store exactly one keypair per wallet.
- **Wallet encryption:** protect the secret key at rest using passphrase-derived encryption (so stealing the wallet file does not reveal the key).
- **Scanning:** read the blockchain and find outputs that pay to the wallet's address, then determine which remain unspent.
- **Retroactive AML (taint):** for each received coin, trace its provenance backwards through the full chain history; if any ancestor output touches a blocklisted address, label the coin "tainted".

## 1.9 The role of the miner
The miner enforces the ledger rules:

- **Validation:** check ownership (signatures), value conservation, existence of spent coins, and no double-spend.
- **Bookkeeping:** maintain the UTXO set correctly across blocks.
- **AML enforcement:** reject transactions that violate a simple blocklist rule (no outputs paying to blocklisted addresses).
- **Robustness:** avoid algorithmic complexity / collision DoS by storing UTXOs in a data structure with good worst-case performance.

---

# 2) What we provide

We provide a starter codebase and reference artifacts that fix all serialization details and define data formats so that everyone agrees on identifiers like `txid`.

## 2.1 Provided files

```
project/
├── crypto_utils.py       # Cryptographic helper functions (do not modify)
├── chain_utils.py        # Chain/block parsing and hashing utilities (do not modify)
├── wallet.py             # YOUR IMPLEMENTATION (wallet stubs)
├── miner.py              # YOUR IMPLEMENTATION (miner stubs)
├── chains/
│   ├── genesis.json      # The genesis block (initial coin distribution)
│   ├── chain_simple.json # A short chain for basic testing
│   └── chain_aml.json    # A chain with taint/blocklist scenarios
├── blocklist.json        # List of blocklisted public key addresses
└── tests/
    ├── test_wallet.py    # Unit and integration tests for the wallet
    └── test_miner.py     # Unit and integration tests for the miner
```

- **Chain files:** a canonical genesis block and multiple example chains to test wallet and miner functionality.
- **Blocklist file:** a JSON list of blocklisted public key hex strings for AML checks.
- **`crypto_utils.py`:** all cryptographic primitives (ECDSA, hashing, KDF, encryption).
- **`chain_utils.py`:** block/transaction parsing and canonical hashing functions.

## 2.2 Data formats (JSON)

All data is stored and exchanged as JSON. The canonical serialization for hashing uses `json.dumps(..., sort_keys=True, separators=(',', ':'))` encoded as UTF-8.

### Chain file
A chain file is a JSON array of blocks, ordered from genesis (index 0) to tip:

```json
[
  { "prev_hash": null, "transaction": { ... } },
  { "prev_hash": "a3f9...", "transaction": { ... } }
]
```

`prev_hash` is `null` for the genesis block and a hex SHA-256 string for all subsequent blocks.

### Transaction
```json
{
  "inputs": [
    {
      "prev_txid": "d4e8...",
      "prev_out_idx": 0,
      "signature": "3045..."
    }
  ],
  "outputs": [
    { "value": 40, "recipient": "02ab..." },
    { "value": 10, "recipient": "03cd..." }
  ]
}
```

- `prev_txid`: hex `txid` of the transaction whose output is being spent.
- `prev_out_idx`: integer index into that transaction's `outputs` array.
- `signature`: DER-encoded ECDSA signature, hex-encoded. Computed over the **signing bytes** (see below).
- `value`: a non-negative integer (no fractional coins).
- `recipient`: compressed SEC-encoded secp256k1 public key, hex-encoded (33 bytes = 66 hex chars).

#### Genesis transaction
The genesis transaction has an empty `inputs` list and one or more `outputs`:

```json
{
  "inputs": [],
  "outputs": [
    { "value": 100, "recipient": "02ab..." },
    { "value": 50,  "recipient": "03cd..." }
  ]
}
```

### Transaction identifiers

**`txid`** is the hex SHA-256 digest of the canonical JSON of the **full** transaction (including signatures):

```
txid = sha256_hex(canonical_json(transaction))
```

**Signing bytes** are what each input's signature covers. To avoid a circular dependency (signing a field that doesn't exist yet), signatures are computed over the canonical JSON of the transaction **with all `signature` fields replaced by `null`**:

```json
{
  "inputs": [
    { "prev_txid": "d4e8...", "prev_out_idx": 0, "signature": null }
  ],
  "outputs": [
    { "value": 40, "recipient": "02ab..." }
  ]
}
```

```
signing_bytes = canonical_json(tx_with_null_sigs).encode("utf-8")
```

These raw bytes are passed directly to `sign()` and `verify()`; both functions apply SHA-256 internally before the ECDSA operation. All inputs in a transaction are signed over the same `signing_bytes`, so a single signing operation covers the entire transaction structure.

### Block hash

```
block_hash = sha256_hex(canonical_json(block))
```

This covers both `prev_hash` and `transaction` (including signatures).

### Wallet file
The wallet file is a JSON object. The plaintext keypair is encrypted using AES-256-GCM with a key derived from the passphrase via scrypt.

```json
{
  "version": 1,
  "kdf": "scrypt",
  "kdf_params": { "n": 16384, "r": 8, "p": 1 },
  "salt": "a1b2c3...",
  "nonce": "d4e5f6...",
  "ciphertext": "7f8a9b..."
}
```

- `salt`: 16 random bytes, hex-encoded.
- `nonce`: 12 random bytes, hex-encoded (AES-GCM nonce).
- `ciphertext`: AES-256-GCM ciphertext with the 16-byte authentication tag appended, hex-encoded.

The **plaintext** (before encryption) is the UTF-8 encoding of:

```json
{
  "secret_key": "e9f0...",
  "public_key": "02ab..."
}
```

- `secret_key`: 32-byte raw secp256k1 private key scalar, hex-encoded.
- `public_key`: 33-byte compressed SEC-encoded public key, hex-encoded.

### Blocklist file
```json
["02ab...", "03cd...", "02ef..."]
```

A JSON array of compressed public key hex strings.

## 2.3 Provided helper functions

Import these in your `wallet.py` and `miner.py`. **Do not modify these files.**

### `crypto_utils.py`

```python
def keygen() -> tuple[str, str]:
    """
    Generate a fresh secp256k1 keypair.
    Returns (secret_key_hex, public_key_hex).
    - secret_key_hex: 64-char hex (32 bytes, raw scalar)
    - public_key_hex: 66-char hex (33 bytes, compressed SEC encoding)
    """

def sign(secret_key_hex: str, message_bytes: bytes) -> str:
    """
    ECDSA-sign message_bytes with the given secret key.
    Returns a DER-encoded signature as a hex string.
    """

def verify(public_key_hex: str, message_bytes: bytes, signature_hex: str) -> bool:
    """
    Verify a DER-encoded ECDSA signature.
    Returns True if valid, False otherwise. Never raises on bad input.
    """

def sha256(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest of data."""

def sha256_hex(data: bytes) -> str:
    """Return the lowercase hex SHA-256 digest of data."""

def kdf(passphrase: str, salt_hex: str) -> bytes:
    """
    Derive a 32-byte AES key from passphrase using scrypt
    with params n=16384, r=8, p=1 and the given salt (hex).
    """

def aes_encrypt(key: bytes, plaintext: bytes) -> tuple[str, str]:
    """
    AES-256-GCM encrypt plaintext under key.
    Returns (nonce_hex, ciphertext_hex) where ciphertext includes the 16-byte tag.
    """

def aes_decrypt(key: bytes, nonce_hex: str, ciphertext_hex: str) -> bytes:
    """
    AES-256-GCM decrypt. Raises ValueError if authentication fails.
    """
```

### `chain_utils.py`

```python
def parse_chain(path: str) -> list[dict]:
    """
    Load a chain JSON file and return an ordered list of block dicts,
    from genesis (index 0) to tip.
    """

def parse_transaction(block: dict) -> dict:
    """Extract and return the transaction dict from a block dict."""

def compute_block_hash(block: dict) -> str:
    """
    Compute and return the canonical SHA-256 hex hash of a block.
    This is the value stored in the next block's prev_hash field.
    """

def compute_txid(transaction: dict) -> str:
    """
    Compute and return the canonical SHA-256 hex txid of a transaction
    (over the full transaction including signatures).
    """

def compute_signing_bytes(transaction: dict) -> bytes:
    """
    Return the bytes to pass to sign() / verify() for each input.
    These are the UTF-8-encoded canonical JSON of the transaction with
    all 'signature' fields set to null (sign()/verify() apply SHA-256
    internally — do not hash these bytes yourself).
    """

def load_blocklist(path: str) -> set[str]:
    """Load blocklist.json and return a set of public key hex strings."""
```

---

# 3) What you will implement

You submit exactly two files: **`wallet.py`** and **`miner.py`**. Each contains function stubs that you must fill in. You may import `crypto_utils` and `chain_utils` freely, as well as Python standard library modules. Do not add third-party dependencies.

## 3.1 Wallet functions (`wallet.py`)

### Key management and wallet file

```python
def wallet_create(passphrase: str) -> dict:
    """
    Create a new wallet.
    - Generate one fresh secp256k1 keypair.
    - Encrypt the keypair under passphrase using the wallet file format.
    - Return the wallet file as a dict (ready to be JSON-serialized).
    """
    raise NotImplementedError

def wallet_open(wallet_file: dict, passphrase: str) -> dict:
    """
    Open an existing wallet file.
    - Derive the key from passphrase and the stored salt.
    - Decrypt and parse the plaintext keypair.
    - Return a wallet state dict with keys 'secret_key' and 'public_key' (both hex strings).
    Raise ValueError if the passphrase is wrong or the file is malformed.
    """
    raise NotImplementedError

def wallet_save(wallet_state: dict, passphrase: str) -> dict:
    """
    Re-encrypt a wallet state and return it as a wallet file dict.
    wallet_state has keys 'secret_key' and 'public_key' (both hex strings).
    """
    raise NotImplementedError
```

### Scanning for owned coins

```python
def wallet_scan_for_coins(chain: list[dict], wallet_state: dict) -> list[dict]:
    """
    Scan the chain and return the wallet's current unspent outputs.

    Each returned item is a dict:
      {
        "txid":    <str>,   # txid of the transaction containing this output
        "out_idx": <int>,   # index of this output in that transaction's outputs list
        "value":   <int>,   # coin value
        "recipient": <str>  # public key hex (will equal the wallet's public_key)
      }

    An output is included only if:
    - its recipient matches wallet_state['public_key'], AND
    - it has not been spent by any later input in the chain.
    """
    raise NotImplementedError
```

### Retroactive AML / taint classification

```python
def wallet_classify_coins_by_taint(
    chain: list[dict],
    owned_utxos: list[dict],
    blocklist: set[str],
) -> dict:
    """
    Classify each owned UTXO as tainted or untainted.

    For each UTXO, trace its ancestry backwards through the full chain:
    follow each input back to the output it spent, then follow those
    outputs' inputs, and so on, until you reach the genesis transaction.
    If ANY ancestor output has a recipient in blocklist, the UTXO is tainted.

    Return:
      {
        "tainted":   [ <utxo_dict>, ... ],
        "untainted": [ <utxo_dict>, ... ]
      }
    """
    raise NotImplementedError
```

## 3.2 Miner functions (`miner.py`)

### UTXO bookkeeping

```python
def utxo_initialize(genesis_block: dict) -> dict:
    """
    Build and return the initial UTXO set from the genesis block.

    The genesis transaction has no inputs. All its outputs become the
    initial UTXOs.

    The UTXO set maps outpoint tuples to output dicts:
      (txid: str, out_idx: int) -> {"value": int, "recipient": str}

    You must choose a data structure that provides good worst-case
    performance and is not vulnerable to algorithmic complexity attacks.
    Briefly justify your choice in a comment.
    """
    raise NotImplementedError

def utxo_apply_transaction(utxo_set: dict, transaction: dict) -> dict:
    """
    Apply a (already-validated) transaction to the UTXO set.
    - Remove each input's referenced outpoint from utxo_set.
    - Add each new output as a fresh UTXO.
    Return the updated utxo_set (may mutate in place and return self).
    """
    raise NotImplementedError
```

### Transaction validation

```python
def transaction_validate(
    transaction: dict,
    utxo_set: dict,
    blocklist: set[str],
) -> None:
    """
    Validate a transaction. Raise ValueError with a descriptive message
    if any check fails. Return None (implicitly) if valid.

    Checks (in order):
    1. No duplicate input outpoints within this transaction.
    2. Every input refers to an existing UTXO in utxo_set.
    3. Every input carries a valid ECDSA signature from the UTXO's owner.
    4. Sum of input values == sum of output values (no money creation).
    5. AML: no output's recipient is in blocklist.
    """
    raise NotImplementedError
```

### Appending blocks

```python
def chain_append_block(
    chain: list[dict],
    utxo_set: dict,
    transaction: dict,
    blocklist: set[str] | None = None,
) -> tuple[list[dict], dict]:
    """
    Validate and append a new block to the chain.

    - Validate the transaction against utxo_set and blocklist
      (raise ValueError if invalid).
    - Compute prev_hash from the current chain tip.
    - Construct the new block: {"prev_hash": <str>, "transaction": <dict>}.
    - Append the block to chain.
    - Apply the transaction to utxo_set.
    - Return (updated_chain, updated_utxo_set).

    blocklist defaults to an empty set if not provided.
    """
    raise NotImplementedError
```

---

# 4) Threat model

We assume the adversary is active: they can submit arbitrary inputs to your wallet/miner code and can steal wallet files from disk. Assume an adversary can:
- **Wallet theft (offline):** copy or steal the encrypted wallet file and attempt offline guessing of the passphrase.
- **Double-spend attempts:** try to spend the same outpoint twice (within one transaction or across different blocks).
- **Unauthorized spending:** try to spend coins locked to someone else's address.
- **Money creation:** try to create value by making output sums exceed input sums, or by referencing nonexistent outpoints.
- **Denial of service:** attempt algorithmic complexity attacks (e.g., adversarial identifiers that degrade naive hash maps).

---

# 5) Cryptographic design notes

These are provided for your understanding. You do not implement these primitives.

## Signature scheme: ECDSA over secp256k1
- The same curve used by Bitcoin.
- Keys: 32-byte private scalar; 33-byte compressed public key.
- Signatures are DER-encoded and stored as hex strings.
- Library: `cryptography` (Python package).

## Wallet encryption: scrypt + AES-256-GCM
- **KDF:** scrypt (n=16384, r=8, p=1) produces a 32-byte symmetric key from the passphrase and a random 16-byte salt.
- **Encryption:** AES-256-GCM with a random 12-byte nonce. The 16-byte authentication tag is appended to the ciphertext. A wrong passphrase will produce an authentication failure, not silently corrupt data.
- **Why this matters:** an attacker who steals the wallet file must brute-force the passphrase through scrypt, which is intentionally slow and memory-hard.

## Hashing: SHA-256
- Used for block hashes, txids, and signing bytes.
- Library: Python standard library `hashlib`.
