"""
dns_crypto.py: shared cryptographic module for the CSC154 DNS Security Simulation.

Used by:
  server.py  -> key generation, saving and loading, signing
  client.py  -> fingerprint check, canonical string, signature verification

Protocol reference: PROTOCOL.md.

Crypto choices match the course sample (secure_message.py):
  RSA-2048, SHA-256, RSA-PSS (MGF1 SHA-256, MAX_LENGTH salt), PEM serialization.

Ownership: Babar writes this file, iesa reviews it. After v1 is agreed, changes go
through a pull request approved by the other person.
"""

import base64
import hashlib
import ipaddress
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils


# ---------------------------------------------------------------------------
# Protocol constants
# ---------------------------------------------------------------------------
PROTOCOL_LABEL = "DNSSIM"
PROTOCOL_VERSION = 1
SIGNATURE_ALGORITHM = "RSA-PSS-SHA256"
RSA_KEY_SIZE = 2048
SIGNATURE_BYTES = RSA_KEY_SIZE // 8  # 256

# Same padding object as the course sample.
PSS = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH,
)

# The 12 signed fields, in canonical order (after the "DNSSIM" label).
SIGNED_FIELDS = (
    "version",
    "signature_algorithm",
    "status",
    "transaction_id",
    "nonce",
    "name",
    "record_type",
    "address",
    "ttl",
    "key_id",
    "inception",
    "expiration",
)

# Field format rules.
HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
LABEL_RE = re.compile(r"^[a-z0-9-]{1,63}$")
RECORD_TYPE_RE = re.compile(r"^[A-Z0-9]{1,10}$")
MAX_NAME_LENGTH = 253
MAX_TTL = 86400


# ---------------------------------------------------------------------------
# Key generation and PEM serialization (step 2)
# ---------------------------------------------------------------------------
def generate_keypair():
    """Create a new RSA-2048 key pair. Returns (private_key, public_key)."""
    raise NotImplementedError("Step 2")


def save_private_key(private_key, path, password: bytes):
    """Save the private key as encrypted PKCS8 PEM (BestAvailableEncryption)."""
    raise NotImplementedError("Step 2")


def load_private_key(path, password: bytes):
    """Load an encrypted PKCS8 PEM private key."""
    raise NotImplementedError("Step 2")


def save_public_key(public_key, path):
    """Save the public key as SubjectPublicKeyInfo PEM."""
    raise NotImplementedError("Step 2")


def load_public_key(path):
    """Load a SubjectPublicKeyInfo PEM public key from a file."""
    raise NotImplementedError("Step 2")


def public_key_to_pem(public_key) -> str:
    """Return the public key as a PEM string (for the public_key response field)."""
    raise NotImplementedError("Step 2")


def public_key_from_pem(pem: str):
    """Parse a PEM string into a public key. Must be RSA and at least 2048 bits."""
    raise NotImplementedError("Step 2")


# ---------------------------------------------------------------------------
# Trust anchor
# ---------------------------------------------------------------------------
def fingerprint(public_key) -> str:
    """SHA-256 of the DER SubjectPublicKeyInfo bytes, as 64 lowercase hex chars.

    This value is both the key_id and the trust anchor.
    """
    raise NotImplementedError("Step 2")


# ---------------------------------------------------------------------------
# Canonical form, signing, verifying
# ---------------------------------------------------------------------------
def canonical_bytes(fields: dict) -> bytes:
    """Build DNSSIM|version|...|expiration from the 12 signed fields, as UTF-8.

    Raises ValueError if any field is missing or has the wrong format.
    """
    raise NotImplementedError("Step 2")


def sign(private_key, canonical: bytes) -> str:
    """Hash with SHA-256, sign the digest with RSA-PSS (Prehashed), return base64."""
    raise NotImplementedError("Step 2")


def verify(public_key, canonical: bytes, signature_b64: str) -> bool:
    """Return True only if signature_b64 is a valid signature over canonical."""
    raise NotImplementedError("Step 2")


# ---------------------------------------------------------------------------
# Field format checks
# ---------------------------------------------------------------------------
def is_hex32(value) -> bool:
    """transaction_id and nonce: 32 lowercase hex chars."""
    raise NotImplementedError("Step 2")


def is_valid_name(value) -> bool:
    """Normalized domain name: lowercase labels, no trailing dot, at most 253 chars."""
    raise NotImplementedError("Step 2")


def is_valid_record_type(value) -> bool:
    """Matches ^[A-Z0-9]{1,10}$ (only "A" is supported, checked by the server)."""
    raise NotImplementedError("Step 2")


def is_valid_ipv4(value) -> bool:
    """IPv4 in canonical dotted form, for example 192.168.1.10."""
    raise NotImplementedError("Step 2")


def is_valid_ttl(value) -> bool:
    """Integer from 0 to 86400. Booleans are rejected."""
    raise NotImplementedError("Step 2")
