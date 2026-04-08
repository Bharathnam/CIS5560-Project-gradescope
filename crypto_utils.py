"""
crypto_utils.py — Cryptographic primitives for the CIS 5560 blockchain project.

DO NOT MODIFY THIS FILE.

Provides:
  - secp256k1 ECDSA key generation, signing, and verification
  - SHA-256 hashing
  - scrypt key derivation
  - AES-256-GCM authenticated encryption / decryption
"""

import hashlib
import os

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ---------------------------------------------------------------------------
# Key generation
# ---------------------------------------------------------------------------

def keygen() -> tuple[str, str]:
    """
    Generate a fresh secp256k1 keypair.

    Returns:
        (secret_key_hex, public_key_hex) where:
        - secret_key_hex is a 64-character hex string (32 bytes, raw scalar)
        - public_key_hex is a 66-character hex string (33 bytes, compressed SEC)
    """
    private_key = ec.generate_private_key(ec.SECP256K1())
    sk_int = private_key.private_numbers().private_value
    sk_hex = sk_int.to_bytes(32, "big").hex()
    pk_bytes = private_key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.CompressedPoint,
    )
    pk_hex = pk_bytes.hex()
    return sk_hex, pk_hex


# ---------------------------------------------------------------------------
# ECDSA signatures
# ---------------------------------------------------------------------------

def sign(secret_key_hex: str, message_bytes: bytes) -> str:
    """
    ECDSA-sign message_bytes with the given secp256k1 secret key.

    Internally hashes message_bytes with SHA-256 before signing.

    Args:
        secret_key_hex: 64-character hex string (32-byte private scalar).
        message_bytes:  Arbitrary bytes to sign (will be SHA-256 hashed).

    Returns:
        DER-encoded ECDSA signature as a lowercase hex string.
    """
    sk_int = int(secret_key_hex, 16)
    private_key = ec.derive_private_key(sk_int, ec.SECP256K1())
    signature = private_key.sign(message_bytes, ec.ECDSA(hashes.SHA256()))
    return signature.hex()


def verify(public_key_hex: str, message_bytes: bytes, signature_hex: str) -> bool:
    """
    Verify a DER-encoded ECDSA signature.

    Args:
        public_key_hex: 66-character hex string (33-byte compressed SEC public key).
        message_bytes:  The original message bytes that were signed.
        signature_hex:  DER-encoded ECDSA signature as a hex string.

    Returns:
        True if the signature is valid for (public_key, message_bytes), False otherwise.
        Never raises on malformed or invalid input — returns False instead.
    """
    try:
        pub_bytes = bytes.fromhex(public_key_hex)
        public_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), pub_bytes)
        sig_bytes = bytes.fromhex(signature_hex)
        public_key.verify(sig_bytes, message_bytes, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------

def derive_public_key(secret_key_hex: str) -> str:
    """
    Derive the compressed secp256k1 public key from a private key.

    Args:
        secret_key_hex: 64-character hex string (32-byte private scalar).

    Returns:
        66-character hex string (33-byte compressed SEC public key).
    """
    sk_int = int(secret_key_hex, 16)
    private_key = ec.derive_private_key(sk_int, ec.SECP256K1())
    pk_bytes = private_key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.CompressedPoint,
    )
    return pk_bytes.hex()


def sha256(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest of data."""
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    """Return the lowercase hex SHA-256 digest of data."""
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Key derivation (scrypt)
# ---------------------------------------------------------------------------

# Fixed scrypt parameters — do not change; these define the wallet file format.
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32


def kdf(passphrase: str, salt_hex: str) -> bytes:
    """
    Derive a 32-byte AES key from a passphrase using scrypt.

    Parameters are fixed at n=16384, r=8, p=1 (matching the wallet file format).

    Args:
        passphrase: The user's passphrase (unicode string).
        salt_hex:   Hex-encoded 16-byte random salt.

    Returns:
        32-byte derived key suitable for AES-256-GCM.
    """
    salt = bytes.fromhex(salt_hex)
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )


# ---------------------------------------------------------------------------
# Authenticated encryption (AES-256-GCM)
# ---------------------------------------------------------------------------

def aes_encrypt(key: bytes, plaintext: bytes) -> tuple[str, str]:
    """
    Encrypt plaintext using AES-256-GCM with a freshly generated random nonce.

    Args:
        key:       32-byte AES key (e.g., from kdf()).
        plaintext: Bytes to encrypt.

    Returns:
        (nonce_hex, ciphertext_hex) where ciphertext already includes the
        16-byte GCM authentication tag appended at the end.
    """
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return nonce.hex(), ciphertext.hex()


def aes_decrypt(key: bytes, nonce_hex: str, ciphertext_hex: str) -> bytes:
    """
    Decrypt an AES-256-GCM ciphertext (with appended authentication tag).

    Args:
        key:            32-byte AES key.
        nonce_hex:      Hex-encoded 12-byte nonce used during encryption.
        ciphertext_hex: Hex-encoded ciphertext with 16-byte GCM tag appended.

    Returns:
        Decrypted plaintext bytes.

    Raises:
        ValueError: If the authentication tag check fails (wrong key, wrong
                    nonce, or corrupted ciphertext).
    """
    try:
        nonce = bytes.fromhex(nonce_hex)
        ciphertext = bytes.fromhex(ciphertext_hex)
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(nonce, ciphertext, None)
    except Exception as exc:
        raise ValueError("Decryption failed: wrong passphrase or corrupted wallet file") from exc
