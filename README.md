# CSC154 DNS Security Simulation

A small Python DNS client and server that demonstrates the core idea of DNSSEC: the server
signs each DNS answer, and the client accepts the IP address only after checking the
signature against a trusted public-key fingerprint (trust anchor).

- Server, key management and signing: Babar
- Client and demo video: iesa
- Shared message format and signing rules: [PROTOCOL.md](PROTOCOL.md)

## Project files

| File | Purpose |
| --- | --- |
| `dns_crypto.py` | Shared crypto module: RSA-2048 keys, PEM files, fingerprint, canonical string, RSA-PSS SHA-256 sign and verify |
| `server.py` | DNS server: loads records, signs answers, returns errors, logs queries and responses |
| `records.json` | DNS records the server answers for |
| `test_server.py` | Standalone checks for the server (not the real client) |
| `client.py` | DNS client (iesa) |
| `PROTOCOL.md` | Shared protocol between client and server |
| `requirements.txt` | Python dependencies |

Generated locally and never committed: `keys/` (private and public key), `trust/` (trust
anchor), `logs/` (server log).

## Setup

Requires Windows and Python 3.10 or newer. Run these in PowerShell (the VS Code terminal):

```powershell
cd CSC154-DNS-Project
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

If PowerShell blocks `Activate.ps1`, run this once and try again:
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

## Server (Babar)

To be completed as the server is built:

1. Create the signing keys and trust anchor
2. Start the server
3. Run the standalone server tests
4. Demo modes for the video

## Client (iesa)

To be completed by iesa.
