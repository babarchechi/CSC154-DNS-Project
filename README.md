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
| `test_client.py` | Offline client validation and security tests |
| `test_client_network.py` | Client/server integration and response transport tests |
| `DEMO.md` | Two-minute video recording outline |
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

**1. Run the offline security tests first (no server or key files required)**

```powershell
python -m unittest -v test_client
```

These call the client's validator directly, using temporary in-memory signing keys.
They cover valid answers, modified names/types/IPs, wrong and substituted keys,
corrupted and missing signatures, replay, stale/future responses, clock skew,
malformed fields, and safe error display.

**2. Provision the trust anchor**

For a demo on one machine, use the `trust/trust_anchor.txt` created by the server's
`--init-keys` command. On two machines, obtain the **server's** fingerprint through
a separate trusted channel and save it locally or pass it with `--trust-anchor`.
Do not generate a different server key on the client machine to establish trust.
The client needs no private key and refuses to proceed without a valid anchor.

**3. Query the running server**

Open another terminal in the project directory and activate `.venv`:

```powershell
python client.py www.example.com
python client.py mail.example.com
python client.py nope.example.com
python client.py www.example.com --record-type AAAA
```

The first command should print:

```text
VERIFIED: www.example.com A 192.168.1.10 (TTL 300s)
```

The last two commands produce unsigned error messages, marked `(unverified)`, and
exit with code 1. They never display an address. Validation failures print
`REJECTED: <reason>` and exit with code 1; successful answers exit with code 0.

Optional connection and trust settings:

```powershell
python client.py www.example.com --host 127.0.0.1 --port 8053 --trust-anchor-file trust/trust_anchor.txt
# Replace the placeholder with the server's actual 64-character lowercase fingerprint:
python client.py www.example.com --trust-anchor "paste-the-server-fingerprint-here"
```

User names are lowercased and one trailing dot is removed. Record types are
uppercased. Each query has a fresh independent transaction ID and nonce.

**4. Run integration checks**

```powershell
python -m unittest -v test_client_network
```

These start a temporary server on an available loopback port with in-memory keys;
no separately running server is required. They check both records, unsigned errors,
five concurrent clients, CLI output, the existing server suite, fragmented input,
size limits, and timeouts. To run all client tests together:

```powershell
python -m unittest -v test_client test_client_network
```

### Client validation rules

The client checks a bounded newline-terminated UTF-8 JSON response, header/version,
transaction ID, nonce, status, original question, signed-field types/formats,
trust-anchor fingerprint, RSA-PSS signature, and validity window, in that order.
It rejects duplicate JSON fields. `signed_fields` received from the server never
controls verification: the shared crypto module supplies the fixed signing list.
Only a fully validated answer is returned for display. Unsigned server errors use
local messages; the server's arbitrary error text is not printed.

Connections have a five-second timeout, and the complete response line must arrive
within five seconds. The response limit is 16,384 bytes including the final newline.
Validity permits 30 seconds of clock skew, requires expiration after inception, and
limits the signed interval to 3,600 seconds. No address cache is implemented.

### Demo and limitations

Follow [DEMO.md](DEMO.md) for the video. This simulates DNSSEC concepts using JSON
over TCP; it is not a DNS wire-protocol implementation or a DNSSEC trust chain.
Responses are signed per query. Messages are not encrypted. Unsigned errors cannot
authenticate that a name is absent and are displayed as unverified. Version 1 uses
the server's generated RSA-2048 keys and 256-byte signatures; the shared module's
larger-key inconsistency remains a server/shared-module follow-up.

The assignment deliverables mention encryption/decryption despite the main DNSSEC
requirements specifying signing/verification and no confidentiality. Confirm that
wording with the instructor before recording the final video or writing the report.
