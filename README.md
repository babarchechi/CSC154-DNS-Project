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

All commands run in the project folder with `.venv` active.

**1. Create the signing keys (once per machine)**

```powershell
python server.py --init-keys
```

Enter a password twice. This creates `keys/server_private.pem` (encrypted),
`keys/server_public.pem`, and `trust/trust_anchor.txt` (the fingerprint the client trusts).
Give the client the trust anchor file or the printed fingerprint, never the private key.

**2. Start the server**

```powershell
python server.py
```

Enter the same password. The server listens on `127.0.0.1:8053` and logs every query and
response to the console and `logs/server.log`. Press Ctrl+C to stop it. To skip the password
prompt, set `$env:DNS_KEY_PASSWORD` in that terminal first. Use `--host` and `--port` to change
the address.

**3. Test the server on its own**

With the server running, open a second terminal (activate `.venv` again) and run:

```powershell
python test_server.py
```

It checks signed answers for both records, a modified IP failing the signature check, that
no private key is sent, `NXDOMAIN` for an unknown name, `NOTIMP` for `AAAA`, `FORMERR` for
malformed queries, and five clients querying at the same time.

## Client (iesa)

To be completed by iesa.
