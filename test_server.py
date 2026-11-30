"""
test_server.py: standalone checks for server.py (owner: Babar).

This is not the real client (client.py belongs to iesa). It sends real queries to a
running server and checks the replies with dns_crypto, so the server can be tested
on its own.

Usage (with the server running in another terminal):
  python test_server.py
"""

import argparse
import json
import secrets
import socket
import threading
import time
from pathlib import Path

import dns_crypto

TRUST_ANCHOR_PATH = Path(__file__).resolve().parent / "trust" / "trust_anchor.txt"


def send_raw(host: str, port: int, line: bytes) -> dict:
    """Send one raw line and return the parsed JSON reply."""
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.sendall(line)
        reply = sock.makefile("rb").readline(16385)
    return json.loads(reply)


def query(host: str, port: int, name: str, record_type: str = "A"):
    """Build a DNS_QUERY, send it, return (query, response)."""
    q = {
        "type": "DNS_QUERY",
        "version": 1,
        "transaction_id": secrets.token_hex(16),
        "name": name,
        "record_type": record_type,
        "nonce": secrets.token_hex(16),
    }
    return q, send_raw(host, port, (json.dumps(q) + "\n").encode("utf-8"))


def signed_answer_ok(q: dict, r: dict, anchor: str) -> bool:
    """Minimal version of the client checks: echo, trust anchor, signature, validity."""
    try:
        now = int(time.time())
        public_key = dns_crypto.public_key_from_pem(r["public_key"])
        return (r["status"] == "SUCCESS"
                and r["transaction_id"] == q["transaction_id"]
                and r["nonce"] == q["nonce"]
                and r["name"] == q["name"]
                and r["record_type"] == q["record_type"]
                and r["key_id"] == anchor
                and dns_crypto.fingerprint(public_key) == anchor
                and dns_crypto.verify(public_key, dns_crypto.canonical_bytes(r), r["signature"])
                and r["inception"] <= now <= r["expiration"])
    except (KeyError, ValueError):
        return False


def run_tests(host: str, port: int, anchor: str) -> int:
    """Run every check, print PASS or FAIL for each, return the number of failures."""
    results = []

    def check(label, passed):
        results.append(passed)
        print(f"  [{'PASS' if passed else 'FAIL'}] {label}")

    q, r = query(host, port, "www.example.com")
    check("www.example.com returns 192.168.1.10 with a valid signature",
          signed_answer_ok(q, r, anchor) and r["address"] == "192.168.1.10")

    q2, r2 = query(host, port, "mail.example.com")
    check("mail.example.com returns 192.168.1.20 with a valid signature",
          signed_answer_ok(q2, r2, anchor) and r2["address"] == "192.168.1.20")

    check("modified IP in a real response fails the signature check",
          not signed_answer_ok(q, {**r, "address": "10.6.6.6"}, anchor))

    check("response does not contain the private key", "PRIVATE KEY" not in json.dumps(r))

    q, r = query(host, port, "nope.example.com")
    check("unknown name returns unsigned NXDOMAIN with no address",
          r["status"] == "NXDOMAIN" and "address" not in r and "signature" not in r
          and r["transaction_id"] == q["transaction_id"])

    q, r = query(host, port, "www.example.com", "AAAA")
    check("unsupported type AAAA returns NOTIMP", r["status"] == "NOTIMP" and "address" not in r)

    r = send_raw(host, port, b"this is not json\n")
    check("invalid JSON returns FORMERR", r["status"] == "FORMERR" and r["transaction_id"] is None)

    bad = {"type": "DNS_QUERY", "version": 1, "transaction_id": secrets.token_hex(16),
           "name": "www.example.com", "record_type": "A"}
    r = send_raw(host, port, (json.dumps(bad) + "\n").encode())
    check("query without a nonce returns FORMERR", r["status"] == "FORMERR")

    answers = []

    def client_thread():
        cq, cr = query(host, port, "www.example.com")
        answers.append(signed_answer_ok(cq, cr, anchor))

    threads = [threading.Thread(target=client_thread) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    check("5 clients at the same time all get valid signed answers",
          len(answers) == 5 and all(answers))

    failed = results.count(False)
    print(f"\n{len(results) - failed} passed, {failed} failed")
    return failed


def main():
    parser = argparse.ArgumentParser(description="Standalone tests for server.py")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8053)
    args = parser.parse_args()

    if not TRUST_ANCHOR_PATH.exists():
        raise SystemExit("Error: trust/trust_anchor.txt not found. Run: python server.py --init-keys")
    anchor = TRUST_ANCHOR_PATH.read_text(encoding="ascii").strip()
    print(f"Testing server at {args.host}:{args.port}, trust anchor {anchor[:16]}...\n")
    try:
        failed = run_tests(args.host, args.port, anchor)
    except OSError as exc:
        raise SystemExit(f"Error: could not reach the server ({exc}). Is server.py running?")
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
