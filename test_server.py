"""
test_server.py: standalone checks for server.py (owner: Babar).

This is not the real client (client.py belongs to iesa). It sends real queries to a
running server and checks the replies with dns_crypto, so the server can be tested
on its own.

Usage (with the server running in another terminal):
  python test_server.py
  python test_server.py --host 127.0.0.1 --port 8053
"""

import argparse
import json
import secrets
import socket

import dns_crypto


def send_raw(host: str, port: int, line: bytes) -> dict:
    """Send one raw line and return the parsed JSON reply."""
    raise NotImplementedError("Step 6")


def query(host: str, port: int, name: str, record_type: str = "A"):
    """Build a DNS_QUERY, send it, return (query, response)."""
    raise NotImplementedError("Step 6")


def run_tests(host: str, port: int) -> int:
    """Run every check, print PASS or FAIL for each, return the number of failures."""
    raise NotImplementedError("Step 6")


def main():
    parser = argparse.ArgumentParser(description="Standalone tests for server.py")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8053)
    args = parser.parse_args()
    raise SystemExit(run_tests(args.host, args.port))


if __name__ == "__main__":
    main()
