"""
solutions/address.py — Reference implementation of address.py.

FOR INSTRUCTOR USE ONLY.  Do not distribute to students.

This reference solution uses the signature scheme (secp256k1 ECDSA):
  - address = SignPublicKey  (the public key serves as the recipient identifier)
  - authkey = SignPrivateKey (the private key is used to authorize spending)

Students may also choose to use the MAC scheme by assigning:
  - address = MacKey
  - authkey = MacKey
and adapting their Transaction, Wallet, and Validator implementations
accordingly.  With MacScheme, keygen() returns a single MacKey used for
both tagging and verification.
"""

from crypto_utils import SignPublicKey, SignPrivateKey, SignScheme

address = SignPublicKey
authkey = SignPrivateKey


def generate_addr_and_key() -> tuple[address, authkey]:
    """Generate a fresh (address, authkey) pair using the signature scheme."""
    pk, sk = SignScheme.keygen()
    return address(pk), authkey(sk)
