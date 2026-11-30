"""
server.py: authoritative DNS server for the CSC154 DNS Security Simulation (owner: Babar).

Listens for newline-delimited JSON DNS_QUERY messages over TCP and returns signed
DNS_RESPONSE messages. Errors (NXDOMAIN, NOTIMP, FORMERR, SERVFAIL) are unsigned.
Protocol reference: PROTOCOL.md.

Usage:
  python server.py --init-keys      create the signing key pair and trust anchor
  python server.py                  start the server on 127.0.0.1:8053
  python server.py --help           show all options

The private key password is read from the DNS_KEY_PASSWORD environment variable,
or typed at a prompt if that variable is not set.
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
from typing import NamedTuple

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
VALIDITY_SECONDS = 300
SUPPORTED_RECORD_TYPES = ("A",)
PASSWORD_ENV_VAR = "DNS_KEY_PASSWORD"


class ServerKeys(NamedTuple):
    """Everything the server needs to sign. The private key never leaves this process."""
    private_key: object
    key_id: str
    public_pem: str


# ---------------------------------------------------------------------------
# Key management
# ---------------------------------------------------------------------------
def get_password(confirm: bool = False) -> bytes:
    """Read the key password from DNS_KEY_PASSWORD, or prompt for it. Never logged."""
    password = os.environ.get(PASSWORD_ENV_VAR)
    if password is None:
        password = getpass.getpass("Private key password: ")
        if confirm and getpass.getpass("Confirm password: ") != password:
            raise SystemExit("Error: the passwords do not match.")
    if not password:
        raise SystemExit("Error: the private key password cannot be empty.")
    return password.encode("utf-8")


def init_keys(password: bytes):
    """Generate keys, save both PEM files and trust/trust_anchor.txt, print the fingerprint."""
    if PRIVATE_KEY_PATH.exists():
        raise SystemExit(
            f"Error: a signing key already exists in {KEYS_DIR}.\n"
            "Delete the keys folder first if you really want a new key "
            "(the client will then need the new trust anchor)."
        )
    private_key, public_key = dns_crypto.generate_keypair()
    dns_crypto.save_private_key(private_key, PRIVATE_KEY_PATH, password)
    dns_crypto.save_public_key(public_key, PUBLIC_KEY_PATH)

    key_id = dns_crypto.fingerprint(public_key)
    TRUST_ANCHOR_PATH.parent.mkdir(parents=True, exist_ok=True)
    TRUST_ANCHOR_PATH.write_text(key_id + "\n", encoding="ascii")

    print("Created signing key pair:")
    print(f"  private key (encrypted, keep secret): {PRIVATE_KEY_PATH}")
    print(f"  public key:                            {PUBLIC_KEY_PATH}")
    print(f"  trust anchor for the client:           {TRUST_ANCHOR_PATH}")
    print(f"Trust anchor (key_id): {key_id}")


def load_keys(password: bytes) -> ServerKeys:
    """Load the signing key from keys/ and check it matches the saved public key."""
    if not PRIVATE_KEY_PATH.exists():
        raise SystemExit("Error: no signing key found. Run: python server.py --init-keys")
    try:
        private_key = dns_crypto.load_private_key(PRIVATE_KEY_PATH, password)
    except ValueError:
        raise SystemExit("Error: could not load the private key (wrong password?).")

    public_key = private_key.public_key()
    key_id = dns_crypto.fingerprint(public_key)
    if PUBLIC_KEY_PATH.exists():
        saved_id = dns_crypto.fingerprint(dns_crypto.load_public_key(PUBLIC_KEY_PATH))
        if saved_id != key_id:
            raise SystemExit("Error: keys/server_public.pem does not match the private key.")
    return ServerKeys(private_key, key_id, dns_crypto.public_key_to_pem(public_key))


# ---------------------------------------------------------------------------
# Records
# ---------------------------------------------------------------------------
def load_records(path) -> dict:
    """Load records.json and check that every entry is well formed.

    Expected shape: {"www.example.com": {"A": {"address": "192.168.1.10", "ttl": 300}}}
    """
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"Error: could not read {path}: {exc}")
    if not isinstance(data, dict) or not data:
        raise SystemExit(f"Error: {path} must contain at least one record.")

    for name, types in data.items():
        if not dns_crypto.is_valid_name(name):
            raise SystemExit(f"Error in {path}: invalid name {name!r} (use lowercase, no trailing dot).")
        if not isinstance(types, dict) or not types:
            raise SystemExit(f"Error in {path}: {name} has no records.")
        for record_type, record in types.items():
            if record_type not in SUPPORTED_RECORD_TYPES:
                raise SystemExit(f"Error in {path}: {name} uses unsupported type {record_type!r}.")
            if (not isinstance(record, dict)
                    or not dns_crypto.is_valid_ipv4(record.get("address"))
                    or not dns_crypto.is_valid_ttl(record.get("ttl"))):
                raise SystemExit(f"Error in {path}: {name} {record_type} needs a valid address and ttl.")
    return data


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
log = logging.getLogger("dns_server")

UNSIGNED_FIELDS = ("type", "public_key", "signature", "signed_fields", "error")


def setup_logging():
    """Log to the console and logs/server.log. Never logs keys or passwords."""
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s  %(message)s",
        handlers=[logging.StreamHandler(), logging.FileHandler(LOG_PATH, encoding="utf-8")],
    )


def log_response(addr, response: dict):
    """One log line per response. Only public data is logged (never the private key)."""
    client = f"{addr[0]}:{addr[1]}"
    if response["status"] == "SUCCESS":
        log.info("RESPONSE to %s: SUCCESS txid=%s %s %s -> %s ttl=%s key_id=%s... signature=%s... "
                 "valid %s to %s",
                 client, response["transaction_id"], response["name"], response["record_type"],
                 response["address"], response["ttl"], response["key_id"][:16],
                 response["signature"][:16], response["inception"], response["expiration"])
    else:
        log.info("RESPONSE to %s: %s (unsigned) txid=%s error=%s",
                 client, response["status"], response["transaction_id"], response["error"])


# ---------------------------------------------------------------------------
# Building responses
# ---------------------------------------------------------------------------
def build_success(query: dict, record: dict, keys: ServerKeys) -> dict:
    """Signed SUCCESS response (see PROTOCOL.md)."""
    now = int(time.time())
    fields = {
        "version": dns_crypto.PROTOCOL_VERSION,
        "signature_algorithm": dns_crypto.SIGNATURE_ALGORITHM,
        "status": "SUCCESS",
        "transaction_id": query["transaction_id"],
        "nonce": query["nonce"],
        "name": query["name"],
        "record_type": query["record_type"],
        "address": record["address"],
        "ttl": record["ttl"],
        "key_id": keys.key_id,
        "inception": now - INCEPTION_BACKDATE_SECONDS,
        "expiration": now + VALIDITY_SECONDS,
    }
    signature = dns_crypto.sign(keys.private_key, dns_crypto.canonical_bytes(fields))
    return {
        "type": "DNS_RESPONSE",
        **fields,
        "public_key": keys.public_pem,
        "signature": signature,
        "signed_fields": list(dns_crypto.SIGNED_FIELDS),
    }


def build_error(status: str, message: str, query=None) -> dict:
    """Unsigned error response. Echoes transaction_id and nonce only if well formed."""
    query = query if isinstance(query, dict) else {}
    txid, nonce = query.get("transaction_id"), query.get("nonce")
    return {
        "type": "DNS_RESPONSE",
        "version": dns_crypto.PROTOCOL_VERSION,
        "status": status,
        "transaction_id": txid if dns_crypto.is_hex32(txid) else None,
        "nonce": nonce if dns_crypto.is_hex32(nonce) else None,
        "error": message,
    }


def query_problem(query: dict):
    """Return a short description of what is wrong with the query, or None if it is valid."""
    version = query.get("version")
    if query.get("type") != "DNS_QUERY":
        return "invalid field: type"
    if not isinstance(version, int) or isinstance(version, bool) or version != dns_crypto.PROTOCOL_VERSION:
        return "invalid field: version"
    if not dns_crypto.is_hex32(query.get("transaction_id")):
        return "invalid field: transaction_id"
    if not dns_crypto.is_hex32(query.get("nonce")):
        return "invalid field: nonce"
    if not dns_crypto.is_valid_name(query.get("name")):
        return "invalid field: name"
    if not dns_crypto.is_valid_record_type(query.get("record_type")):
        return "invalid field: record_type"
    return None


def handle_query(line: bytes, records: dict, keys: ServerKeys) -> dict:
    """Check the query, look up the record, and return one response dict."""
    try:
        query = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return build_error("FORMERR", "invalid JSON")
    if not isinstance(query, dict):
        return build_error("FORMERR", "query must be a JSON object")

    problem = query_problem(query)
    if problem:
        return build_error("FORMERR", problem, query)
    if query["record_type"] not in SUPPORTED_RECORD_TYPES:
        return build_error("NOTIMP", "record type not supported", query)
    record = records.get(query["name"], {}).get(query["record_type"])
    if record is None:
        return build_error("NXDOMAIN", "name not found", query)
    return build_success(query, record, keys)


# ---------------------------------------------------------------------------
# Networking
# ---------------------------------------------------------------------------
def send_response(conn: socket.socket, response: dict):
    conn.sendall(json.dumps(response, separators=(",", ":")).encode("utf-8") + b"\n")


def handle_client(conn: socket.socket, addr, records: dict, keys: ServerKeys):
    """Read query lines from one client and send one response line per query."""
    client = f"{addr[0]}:{addr[1]}"
    log.info("CONNECT %s", client)
    with conn:
        conn.settimeout(IDLE_TIMEOUT_SECONDS)
        reader = conn.makefile("rb")
        while True:
            try:
                line = reader.readline(MAX_QUERY_BYTES + 1)
            except OSError:  # idle timeout or connection reset
                break
            if not line:
                break
            if len(line) > MAX_QUERY_BYTES:
                log.info("QUERY from %s: over %d bytes", client, MAX_QUERY_BYTES)
                response = build_error("FORMERR", "query too long")
                log_response(addr, response)
                send_response(conn, response)
                break

            log.info("QUERY from %s: %s", client, line.strip().decode("utf-8", errors="replace")[:300])
            try:
                response = handle_query(line.strip(), records, keys)
            except Exception:
                log.exception("Unexpected error while handling a query from %s", client)
                response = build_error("SERVFAIL", "internal server error")
            log_response(addr, response)
            try:
                send_response(conn, response)
            except OSError:
                break
    log.info("DISCONNECT %s", client)


def serve(host: str, port: int, records: dict, keys: ServerKeys):
    """Accept connections forever, one thread per client."""
    with socket.create_server((host, port)) as server:
        server.settimeout(1.0)  # lets Ctrl+C stop the server on Windows
        log.info("DNS server listening on %s:%d (press Ctrl+C to stop)", host, port)
        while True:
            try:
                conn, addr = server.accept()
            except socket.timeout:
                continue
            threading.Thread(target=handle_client, args=(conn, addr, records, keys),
                             daemon=True).start()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def parse_args():
    parser = argparse.ArgumentParser(description="CSC154 DNS Security Simulation server")
    parser.add_argument("--host", default=DEFAULT_HOST, help="address to listen on")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="TCP port")
    parser.add_argument("--init-keys", action="store_true",
                        help="generate a new signing key pair and trust anchor, then exit")
    return parser.parse_args()


def main():
    args = parse_args()
    if args.init_keys:
        init_keys(get_password(confirm=True))
        return

    records = load_records(RECORDS_PATH)
    keys = load_keys(get_password())
    setup_logging()
    log.info("Loaded %d names from %s: %s", len(records), RECORDS_PATH.name, ", ".join(records))
    log.info("Signing key loaded. Trust anchor (key_id): %s", keys.key_id)
    log.info("Signed fields: %s", ", ".join(dns_crypto.SIGNED_FIELDS))
    log.info("Not signed (routing/processing only): %s", ", ".join(UNSIGNED_FIELDS))
    try:
        serve(args.host, args.port, records, keys)
    except KeyboardInterrupt:
        log.info("Server stopped.")
    except OSError as exc:
        raise SystemExit(f"Error: could not listen on {args.host}:{args.port}: {exc}")


if __name__ == "__main__":
    main()
