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
import binascii
import hashlib
import ipaddress
import os
import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils


# ---------------------------------------------------------------------------
# Protocol constants
# ---------------------------------------------------------------------------
PROTOCOL_LABEL = "DNSSIM"
PROTOCOL_VERSION = 1
SIGNATURE_ALGORITHM = "RSA-PSS-SHA256"
SIGNED_STATUS = "SUCCESS"  # only successful answers are signed in v1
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
HEX32_RE = re.compile(r"[0-9a-f]{32}")
HEX64_RE = re.compile(r"[0-9a-f]{64}")
LABEL_RE = re.compile(r"[a-z0-9-]{1,63}")
RECORD_TYPE_RE = re.compile(r"[A-Z0-9]{1,10}")
MAX_NAME_LENGTH = 253
MAX_TTL = 86400


# ---------------------------------------------------------------------------
# Key generation and PEM serialization
# ---------------------------------------------------------------------------
def generate_keypair():
    """Create a new RSA-2048 key pair. Returns (private_key, public_key)."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)
    return private_key, private_key.public_key()


def save_private_key(private_key, path, password: bytes):
    """Save the private key as encrypted PKCS8 PEM (BestAvailableEncryption)."""
    if not password:
        raise ValueError("a password is required to save the private key")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password),
    )
    path.write_bytes(pem)
    try:
        os.chmod(path, 0o600)  # owner read/write only (limited effect on Windows)
    except OSError:
        pass


def load_private_key(path, password: bytes):
    """Load an encrypted PKCS8 PEM private key. Raises ValueError on a wrong password."""
    private_key = serialization.load_pem_private_key(Path(path).read_bytes(), password=password)
    if not isinstance(private_key, rsa.RSAPrivateKey) or private_key.key_size < RSA_KEY_SIZE:
        raise ValueError("private key must be RSA with at least 2048 bits")
    return private_key


def save_public_key(public_key, path):
    """Save the public key as SubjectPublicKeyInfo PEM."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(public_key_to_pem(public_key), encoding="ascii")


def load_public_key(path):
    """Load a SubjectPublicKeyInfo PEM public key from a file."""
    return public_key_from_pem(Path(path).read_text(encoding="ascii"))


def public_key_to_pem(public_key) -> str:
    """Return the public key as a PEM string (for the public_key response field)."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def public_key_from_pem(pem: str):
    """Parse a PEM string into a public key. Must be RSA and at least 2048 bits.

    Raises ValueError if the text is not a valid key of that kind.
    """
    if not isinstance(pem, str):
        raise ValueError("public key must be a PEM string")
    try:
        public_key = serialization.load_pem_public_key(pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError("public key is not valid PEM") from exc
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < RSA_KEY_SIZE:
        raise ValueError("public key must be RSA with at least 2048 bits")
    return public_key


# ---------------------------------------------------------------------------
# Trust anchor
# ---------------------------------------------------------------------------
def fingerprint(public_key) -> str:
    """SHA-256 of the DER SubjectPublicKeyInfo bytes, as 64 lowercase hex chars.

    This value is both the key_id and the trust anchor.
    """
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


# ---------------------------------------------------------------------------
# Canonical form, signing, verifying
# ---------------------------------------------------------------------------
def canonical_bytes(fields: dict) -> bytes:
    """Build DNSSIM|version|...|expiration from the 12 signed fields, as UTF-8.

    Every field is format-checked first, so no part can contain "|".
    Raises ValueError if any field is missing or has the wrong format.
    """
    checks = {
        "version": lambda v: _is_int(v) and v == PROTOCOL_VERSION,
        "signature_algorithm": lambda v: v == SIGNATURE_ALGORITHM,
        "status": lambda v: v == SIGNED_STATUS,
        "transaction_id": is_hex32,
        "nonce": is_hex32,
        "name": is_valid_name,
        "record_type": is_valid_record_type,
        "address": is_valid_ipv4,
        "ttl": is_valid_ttl,
        "key_id": is_hex64,
        "inception": is_valid_timestamp,
        "expiration": is_valid_timestamp,
    }
    parts = [PROTOCOL_LABEL]
    for field in SIGNED_FIELDS:
        if field not in fields:
            raise ValueError(f"missing signed field: {field}")
        value = fields[field]
        if not checks[field](value):
            raise ValueError(f"invalid signed field: {field}")
        parts.append(str(value))
    return "|".join(parts).encode("utf-8")


def sign(private_key, canonical: bytes) -> str:
    """Hash with SHA-256, sign the digest with RSA-PSS (Prehashed), return base64."""
    digest = hashlib.sha256(canonical).digest()
    signature = private_key.sign(digest, PSS, utils.Prehashed(hashes.SHA256()))
    return base64.b64encode(signature).decode("ascii")


def verify(public_key, canonical: bytes, signature_b64: str) -> bool:
    """Return True only if signature_b64 is a valid signature over canonical."""
    if not isinstance(signature_b64, str):
        return False
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except (binascii.Error, ValueError):
        return False
    if len(signature) != SIGNATURE_BYTES:
        return False
    digest = hashlib.sha256(canonical).digest()
    try:
        public_key.verify(signature, digest, PSS, utils.Prehashed(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# ---------------------------------------------------------------------------
# Field format checks
# ---------------------------------------------------------------------------
def _is_int(value) -> bool:
    """True for real integers only (bool is a subclass of int in Python)."""
    return isinstance(value, int) and not isinstance(value, bool)


def is_hex32(value) -> bool:
    """transaction_id and nonce: 32 lowercase hex chars."""
    return isinstance(value, str) and HEX32_RE.fullmatch(value) is not None


def is_hex64(value) -> bool:
    """key_id and trust anchor: 64 lowercase hex chars."""
    return isinstance(value, str) and HEX64_RE.fullmatch(value) is not None


def is_valid_name(value) -> bool:
    """Normalized domain name: lowercase labels, no trailing dot, at most 253 chars."""
    if not isinstance(value, str) or not 0 < len(value) <= MAX_NAME_LENGTH:
        return False
    return all(LABEL_RE.fullmatch(label) for label in value.split("."))


def is_valid_record_type(value) -> bool:
    """Matches [A-Z0-9]{1,10} (only "A" is supported, checked by the server)."""
    return isinstance(value, str) and RECORD_TYPE_RE.fullmatch(value) is not None


def is_valid_ipv4(value) -> bool:
    """IPv4 in canonical dotted form, for example 192.168.1.10."""
    if not isinstance(value, str):
        return False
    try:
        return str(ipaddress.IPv4Address(value)) == value
    except ValueError:
        return False


def is_valid_ttl(value) -> bool:
    """Integer from 0 to 86400. Booleans are rejected."""
    return _is_int(value) and 0 <= value <= MAX_TTL


def is_valid_timestamp(value) -> bool:
    """Unix time in whole seconds (inception, expiration)."""
    return _is_int(value) and value >= 0

