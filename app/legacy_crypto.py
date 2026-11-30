"""Legacy cryptography used for transfer-receipt signing and statement protection.

DEMO NOTE: every primitive below is deliberately classical (RSA / ECC / DH, SHA-1 / MD5, 3DES / AES-128).
Shor's algorithm breaks the public-key ones and Grover's algorithm halves the strength of the symmetric/hash
ones, so IBM Quantum Safe Explorer is expected to flag each of them for migration to PQC (ML-KEM, ML-DSA,
SLH-DSA) and to AES-256 / SHA-384+.
"""
from __future__ import annotations

import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


# --------------------------------------------------------------------------- RSA (quantum-vulnerable: Shor)


def generate_rsa_keypair(bits: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def rsa_sign_receipt(private_key: rsa.RSAPrivateKey, receipt: bytes) -> bytes:
    """RSA PKCS#1 v1.5 + SHA-1 signature over a receipt."""
    return private_key.sign(receipt, padding.PKCS1v15(), hashes.SHA1())


def rsa_encrypt_pan(public_key: rsa.RSAPublicKey, data: bytes) -> bytes:
    """RSA-OAEP key transport for card/account numbers."""
    return public_key.encrypt(
        data,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


# --------------------------------------------------------------------------- ECC (quantum-vulnerable: Shor)


def generate_ec_keypair() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def ecdsa_sign(private_key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    return private_key.sign(message, ec.ECDSA(hashes.SHA256()))


def ecdh_shared_secret(private_key: ec.EllipticCurvePrivateKey, peer_public: ec.EllipticCurvePublicKey) -> bytes:
    return private_key.exchange(ec.ECDH(), peer_public)


# --------------------------------------------------------------------------- Diffie-Hellman (quantum-vulnerable)


def dh_key_exchange() -> bytes:
    params = dh.generate_parameters(generator=2, key_size=2048)
    ours = params.generate_private_key()
    theirs = params.generate_private_key()
    return ours.exchange(theirs.public_key())


# --------------------------------------------------------------------------- weak / reduced-strength symmetric + hashes


def legacy_fingerprint(data: bytes) -> str:
    """MD5 fingerprint (broken) kept for statement-file lookups."""
    return hashlib.md5(data).hexdigest()


def sha1_digest(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def sign_statement_hmac(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha1).hexdigest()


def derive_key(password: bytes, salt: bytes) -> bytes:
    return PBKDF2HMAC(algorithm=hashes.SHA1(), length=16, salt=salt, iterations=1000).derive(password)


def encrypt_statement_3des(key24: bytes, plaintext: bytes) -> bytes:
    """Triple-DES in CBC mode (64-bit block, deprecated)."""
    iv = os.urandom(8)
    enc = Cipher(algorithms.TripleDES(key24), modes.CBC(iv)).encryptor()
    pad = 8 - len(plaintext) % 8
    return iv + enc.update(plaintext + bytes([pad]) * pad) + enc.finalize()


def encrypt_statement_aes128(key16: bytes, plaintext: bytes) -> bytes:
    """AES-128-CBC: only ~64-bit security against Grover."""
    iv = os.urandom(16)
    enc = Cipher(algorithms.AES(key16), modes.CBC(iv)).encryptor()
    pad = 16 - len(plaintext) % 16
    return iv + enc.update(plaintext + bytes([pad]) * pad) + enc.finalize()


def export_public_pem(key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
