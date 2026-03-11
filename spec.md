# CIS 5560 Project Spec Draft

## High-level summary
You will implement two components that operate over a simplified UTXO-based blockchain: a **wallet client** and a **miner**.

- The **wallet** stores encrypted private keys, scans the chain to find coins, and performs retroactive AML “taint” classification.
- The **miner** validates transactions, maintains a **UTXO set** (the current set of spendable coins), enforces an AML blocklist rule, and appends blocks.

To keep scope manageable:
- **No networking** (everything runs locally against chain files).
- **Exactly one transaction per block**.

---

# 1) Project overview

## 1.1 The blockchain
In this project, a blockchain is simply an **append-only log** of blocks:

`B0 -> B1 -> B2 -> ...`

Each block contains exactly one transaction and includes the **hash of the previous block**. There is no consensus, no forks, no re-orgs: the chain is a single authoritative history.

## 1.2 Coins and the UTXO model
We do **not** use account balances. Instead, we use the **UTXO model**:

- A **coin** is a **transaction output** that says: “`value` units belong to `recipient`.”
- If an output has not been spent yet, it is a **UTXO** (Unspent Transaction Output).
- The miner maintains the **UTXO set**: the set of all outputs that currently exist and are spendable.

## 1.3 Transactions
A transaction has two parts:

- **Inputs:** “Which old coins am I spending?”  
  Each input points to a previous output using a pointer `(prev_txid, prev_out_idx)`.

- **Outputs:** “Which new coins am I creating?”  
  Each output specifies a `value` and a `recipient` address.

A typical payment transaction creates:
- one output paying the recipient, and
- one output returning “change” to the sender.

## 1.4 Ownership
Each output is “locked” to a recipient address. To spend an output, the spender must prove they own the corresponding secret key.

This is done by attaching a **digital signature** to each input, which the miner verifies.

**Key idea:** signatures enforce ownership: you cannot spend someone else’s coins.

## 1.5 What makes a transaction valid (miner viewpoint)
The miner treats the UTXO set as the authoritative set of currently spendable coins. A transaction is valid if it answers “yes” to three core questions:

1. **Are you spending real coins?**  
   Every input must refer to an existing, currently-unspent UTXO.

2. **Are you allowed to spend them?**  
   You must prove ownership via a valid signature for each input.

3. **Are you conserving value?**  
   You cannot create money: total value in equals total value out (we omit fees).

On top of that, we add **AML**: the miner rejects transactions that violate a simple blocklist rule.

## 1.6 AML
**AML** stands for **Anti–Money Laundering**. In the real world, AML systems try to reduce illicit financial flows by tracking “bad actors” and flagging or restricting funds connected to them.

In this project, AML is a deliberately simplified policy layer that sits **on top of** normal transaction validity:

- We are given a **blocklist** of addresses (public keys) that are considered “bad.”
- The **miner** enforces a simple rule: it **rejects any transaction that creates an output paying to a blocklisted address**.
- The **wallet** performs **retroactive AML (“taint”)**: even if a coin is currently owned by the wallet, the wallet traces the coin’s history backward through the chain. If any ancestor output in that history was paid to a blocklisted address, the wallet marks the coin **tainted**; otherwise **untainted**.

**Intuition:** Miner-side AML prevents new direct payments to known bad addresses. Wallet-side retroactive AML helps you understand whether coins you received are “connected” to a blocklisted address in their history.

## 1.7 State updates
When a valid transaction is appended in a new block:

- The coins it spends are removed from the **UTXO set**.
- The new outputs it creates are added to the **UTXO set** as new UTXOs.

Because there is one transaction per block, each block is one clean state transition.

## 1.8 The role of the wallet
The wallet is **not** a miner. It does:

- **Key management:** generate/store secret keys.
- **Wallet encryption:** protect secret keys at rest using passphrase-derived encryption (so stealing the wallet file does not reveal keys).
- **Scanning:** read the blockchain and find outputs that pay to the wallet’s addresses, then determine which remain unspent.
- **Retroactive AML (taint):** for each received coin, trace its provenance backwards; if any ancestor touches a blocklisted address, label the coin “tainted”.

## 1.9 The role of the miner
The miner enforces the ledger rules:

- **Validation:** check ownership (signatures), value conservation, existence of spent coins, and no double-spend.
- **Bookkeeping:** maintain the UTXO set correctly across blocks.
- **AML enforcement:** reject transactions that violate a simple blocklist rule (e.g., “no outputs paying to blocklisted addresses”).
- **Robustness:** avoid algorithmic complexity / collision DoS by storing UTXOs in a data structure with good worst-case performance.

---

# 2) What we provide (update after actually implementing this stuff)

We provide a starter codebase and reference artifacts that fix serialization details and define data formats so that everyone agrees on identifiers like `txid`.

## 2.1 Provided artifacts
- **Chain files:** a canonical **genesis block** and multiple example chains to test wallet and miner functionality
- **Blocklist file:** a list of blocklisted addresses for AML checks.
- **Crypto wrappers:** helper functions for signature verification, hashing, and wallet encryption (or stubs with required libraries, depending on language track).

## 2.2 Provided helper functions
We will provide (or you may assume exist) functions with semantics equivalent to the following. Exact names/types vary by language track, but the intent is the same.

### Chain / parsing utilities
- `parse_chain(path) -> Chain`  
  **Description:** Load a chain from disk and return an in-memory representation (ordered list of blocks).

- `parse_block(Block) -> Transaction`  
  **Description:** Parse a contained transaction from a block

### Cryptographic utilities
- `hash(data_bytes) -> bytes32`  
  **Description:** Compute a fixed-length hash (e.g., SHA-256) of the input bytes.

- `signature_sign(secret_key, message_bytes) -> signature_bytes`  
  **Description:** Create a digital signature on `message_bytes` using `secret_key`.

- `signature_verify(public_key, message_bytes, signature_bytes) -> bool`  
  **Description:** Verify that `signature_bytes` is a valid signature on `message_bytes` under `public_key`.

### Wallet crypto utilities
- `password_kdf(passphrase, salt, params) -> key_bytes`  
  **Description:** Derive a symmetric key from a passphrase using a KDF and provided parameters.

- `encrypt(key_bytes, nonce_bytes, plaintext_bytes, associated_data_bytes) -> ciphertext_bytes`  
  **Description:** Encrypt `plaintext_bytes` under `key_bytes` and `nonce_bytes`

- `decrypt(key_bytes, nonce_bytes, ciphertext_bytes, associated_data_bytes) -> plaintext_bytes | error`  
  **Description:** Decrypt `ciphertext_bytes`.


---

# 3) What you will implement

Students implement two modules: **Wallet** and **Miner**. These modules should drop into the provided harness and test vectors.

## 3.1 Wallet functions
The wallet must support encrypted key storage, chain scanning, and taint classification.

### Key management and wallet file
- `wallet_create(passphrase) -> wallet_file`  
  **Description:** Create a new wallet by generating one or more keypairs and returning a serialized, encrypted wallet file protected by `passphrase`.

- `wallet_open(wallet_file, passphrase) -> wallet_state`  
  **Description:** Decrypt and open an existing wallet file, returning an in-memory wallet state containing the secret keys (or handles to them).

- `wallet_save(wallet_state, passphrase) -> wallet_file`  
  **Description:** Serialize and encrypt the current wallet state back to disk format under `passphrase` (e.g., after adding keys).

### Scanning for owned coins
- `wallet_scan_for_coins(chain, wallet_state) -> owned_unspent_outputs`  
  **Description:** Scan the chain to find all outputs paying to the wallet’s addresses, then remove any outputs that are later spent. Return the wallet’s current owned UTXOs.

### Retroactive AML / taint classification
- `wallet_classify_coins_by_taint(chain, owned_unspent_outputs, blocklist) -> { tainted, untainted }`  
  **Description:** For each owned UTXO, trace backwards through its ancestry (following transaction inputs to earlier outputs). If any ancestor output was paid to a blocklisted address, classify it as `tainted`; otherwise classify it as `untainted`.

## 3.2 Miner functions
The miner validates transactions, maintains the UTXO set, enforces AML, and appends blocks.

### UTXO bookkeeping
- `utxo_initialize(genesis_block) -> utxo_set`  
  **Description:** Build the initial UTXO set from the genesis block’s outputs (the project’s initial coin distribution).

- `utxo_apply_transaction(utxo_set, transaction) -> utxo_set`  
  **Description:** Update the UTXO set by removing spent outpoints referenced by `transaction.inputs` and inserting new outpoints for `transaction.outputs`.

### Transaction validation
- `transaction_validate(transaction, utxo_set, blocklist) -> Ok | Error(reason)`  
  **Description:** Check that the transaction is well-formed and satisfies:
  - inputs refer to existing unspent outputs,
  - no duplicate outpoints among inputs,
  - each input proves ownership via a valid signature,
  - value is conserved (sum inputs = sum outputs),
  - AML rule: no output pays to a blocklisted address.

### Appending blocks
- `chain_append_block(chain, utxo_set, transaction) -> { chain', utxo_set' }`  
  **Description:** If `transaction` is valid with respect to `utxo_set`, create a new block containing it, link it to the previous block, append it to `chain`, and return the updated chain and updated UTXO set.

---

# 4) Threat model

We assume the adversary is active: they can submit arbitrary inputs to your wallet/miner code and can steal wallet files from disk. Assume an adversary can:
- **Wallet theft (offline):** copy or steal the encrypted wallet file and attempt offline guessing of the passphrase.
- **Double-spend attempts:** try to spend the same outpoint twice (within one transaction or across different blocks).
- **Unauthorized spending:** try to spend coins locked to someone else’s address.
- **Money creation:** try to create value by making output sums exceed input sums, or by referencing nonexistent outpoints.
- **Denial of service:** attempt algorithmic complexity attacks (e.g., adversarial identifiers that degrade naive hash maps).
