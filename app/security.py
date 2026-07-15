"""
Core cryptographic operations for the Secure Authentication and
Integrity Framework (CS 3340, Unit 4 — Building a Secure Authentication
and Integrity Framework).

Implements the two mechanisms described in the report:

1. Password hashing  — salted, adaptive bcrypt hashing (never store or
   compare plaintext passwords). See OWASP Password Storage Cheat Sheet
   and NIST SP 800-63B.
2. Digital signatures — SHA-256 digest of the transaction payload,
   signed with an RSA private key (RSA-PSS). Verification with the
   public key proves integrity, authenticity, and non-repudiation.
"""

from __future__ import annotations

import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from passlib.context import CryptContext

# --------------------------------------------------------------------------
# 1. Password hashing (login authentication)
# --------------------------------------------------------------------------

# bcrypt automatically generates a unique random salt per password and
# embeds it in the stored hash. rounds=12 is the adaptive work factor:
# raise it over time as hardware gets faster.
pwd_context = CryptContext(schemes=["bcrypt"], bcrypt__rounds=12)


def hash_password(plain_password: str) -> str:
    """Return a salted bcrypt hash. Only this value is stored in the DB."""
    return pwd_context.hash(plain_password)


def verify_password(plain_password: str, stored_hash: str) -> bool:
    """
    Recompute the hash of the submitted password using the salt embedded
    in ``stored_hash`` and compare in constant time. The plaintext
    password is never stored and never compared directly.
    """
    return pwd_context.verify(plain_password, stored_hash)


# --------------------------------------------------------------------------
# 2. Digital signatures (transaction integrity + authentication)
# --------------------------------------------------------------------------

def generate_keypair() -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """
    Generate an RSA-2048 key pair. In production the private key lives in
    an HSM or KMS and the public key is distributed via an X.509
    certificate issued by a trusted CA (PKI).
    """
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


def _canonical_bytes(transaction: dict) -> bytes:
    """
    Serialize the transaction deterministically (sorted keys, no
    whitespace) so signer and verifier hash exactly the same bytes.
    """
    return json.dumps(transaction, sort_keys=True, separators=(",", ":")).encode()


def sign_transaction(transaction: dict, private_key: rsa.RSAPrivateKey) -> bytes:
    """
    SHA-256 digest of the transaction is computed and encrypted with the
    server's PRIVATE key (RSA-PSS). The result is the digital signature.
    """
    return private_key.sign(
        _canonical_bytes(transaction),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def verify_transaction(
    transaction: dict, signature: bytes, public_key: rsa.RSAPublicKey
) -> bool:
    """
    The verifier re-hashes the received transaction and checks the
    signature with the sender's PUBLIC key. Any single-bit change to the
    transaction data makes verification fail (integrity); only the
    private-key holder could have produced a valid signature
    (authentication, non-repudiation).
    """
    try:
        public_key.verify(
            signature,
            _canonical_bytes(transaction),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False


def public_key_pem(public_key: rsa.RSAPublicKey) -> str:
    """Export the public key as PEM so clients/auditors can verify."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
