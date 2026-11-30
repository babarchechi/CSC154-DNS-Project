"""
server.py: authoritative DNS server for the CSC154 DNS Security Simulation (owner: Babar).

Listens for newline-delimited JSON DNS_QUERY messages over TCP and returns signed
DNS_RESPONSE messages. Errors (NXDOMAIN, NOTIMP, FORMERR, SERVFAIL) are unsigned.
Protocol reference: PROTOCOL.md.

Usage:
  python server.py --init-keys      create the signing key pair and trust anchor
  python server.py                  start the server on 127.0.0.1:8053
  python server.py --help           show all options
"""

import argparse
import getpass
import json
import logging
import os
import socket
import threading
import time
from pathlib import Path

import dns_crypto


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
KEYS_DIR = BASE_DIR / "keys"
PRIVATE_KEY_PATH = KEYS_DIR / "server_private.pem"
PUBLIC_KEY_PATH = KEYS_DIR / "server_public.pem"
TRUST_ANCHOR_PATH = BASE_DIR / "trust" / "trust_anchor.txt"
RECORDS_PATH = BASE_DIR / "records.json"
LOG_PATH = BASE_DIR / "logs" / "server.log"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8053
MAX_QUERY_BYTES = 4096
IDLE_TIMEOUT_SECONDS = 30
INCEPTION_BACKDATE_SECONDS = 60
DEFAULT_VALIDITY_SECONDS = 300
SUPPORTED_RECORD_TYPES = ("A",)
PASSWORD_ENV_VAR = "DNS_KEY_PASSWORD"

DEMO_MODES = ("none", "modify-address", "corrupt-signature", "wrong-key", "expired", "unsigned")


# ---------------------------------------------------------------------------
# Key management (step 3)
# ---------------------------------------------------------------------------
def get_password() -> bytes:
    """Read the key password from DNS_KEY_PASSWORD, or prompt for it. Never logged."""
    raise NotImplementedError("Step 3")


def init_keys(password: bytes):
    """Generate keys, save both PEM files and trust/trust_anchor.txt, print the fingerprint."""
    raise NotImplementedError("Step 3")


def load_keys(password: bytes):
    """Load the key pair from keys/. Returns (private_key, public_key, key_id, public_pem)."""
    raise NotImplementedError("Step 3")


# ---------------------------------------------------------------------------
# Records (step 3)
# ---------------------------------------------------------------------------
def load_records(path) -> dict:
    """Load records.json and check that every entry is well formed."""
    raise NotImplementedError("Step 3")


# ---------------------------------------------------------------------------
# Building responses (step 4)
# ---------------------------------------------------------------------------
def build_success(query: dict, record: dict, keys, validity: int, demo: str) -> dict:
    """Signed SUCCESS response (see PROTOCOL.md)."""
    raise NotImplementedError("Step 4")


def build_error(status: str, message: str, query=None) -> dict:
    """Unsigned error response. Echoes transaction_id and nonce only if well formed."""
    raise NotImplementedError("Step 4")


def handle_query(line: bytes, records: dict, keys, validity: int, demo: str) -> dict:
    """Check the query, look up the record, and return one response dict."""
    raise NotImplementedError("Step 4")


# ---------------------------------------------------------------------------
# Networking (step 4)
# ---------------------------------------------------------------------------
def handle_client(conn: socket.socket, addr, records: dict, keys, validity: int, demo: str):
    """Read query lines from one client and send one response line per query."""
    raise NotImplementedError("Step 4")


def serve(host: str, port: int, records: dict, keys, validity: int, demo: str):
    """Accept connections forever, one thread per client."""
    raise NotImplementedError("Step 4")


# ---------------------------------------------------------------------------
# Logging (step 5)
# ---------------------------------------------------------------------------
def setup_logging():
    """Log to the console and logs/server.log. Never logs keys or passwords."""
    raise NotImplementedError("Step 5")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def parse_args():
    parser = argparse.ArgumentParser(description="CSC154 DNS Security Simulation server")
    parser.add_argument("--host", default=DEFAULT_HOST, help="address to listen on")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="TCP port")
    parser.add_argument("--init-keys", action="store_true",
                        help="generate a new signing key pair and trust anchor, then exit")
    parser.add_argument("--validity", type=int, default=DEFAULT_VALIDITY_SECONDS,
                        help="signature lifetime in seconds")
    parser.add_argument("--demo", choices=DEMO_MODES, default="none",
                        help="demo attack mode for the video (off by default)")
    return parser.parse_args()


def main():
    args = parse_args()
    raise NotImplementedError("Steps 3 to 5")


if __name__ == "__main__":
    main()
