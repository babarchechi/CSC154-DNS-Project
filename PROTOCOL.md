# Protocol Summary

Client and server exchange JSON over TCP (`127.0.0.1:8053`), one message per line, each ended by `\n`.

## Messages

Query:

```json
{"type":"DNS_QUERY","version":1,"transaction_id":"<32 hex>","name":"www.example.com","record_type":"A","nonce":"<32 hex>"}
```

Successful response (signed):

```json
{"type":"DNS_RESPONSE","version":1,"status":"SUCCESS","transaction_id":"<echoed>","nonce":"<echoed>",
 "name":"www.example.com","record_type":"A","address":"192.168.1.10","ttl":300,
 "key_id":"<64 hex>","signature_algorithm":"RSA-PSS-SHA256","inception":<unix time>,"expiration":<unix time>,
 "public_key":"<PEM>","signature":"<base64>","signed_fields":[...]}
```

Error response (not signed, never contains an address):

```json
{"type":"DNS_RESPONSE","version":1,"status":"NXDOMAIN","transaction_id":"<echoed or null>","nonce":"<echoed or null>","error":"name not found"}
```

| Status | Meaning |
| --- | --- |
| `SUCCESS` | Name found, signed answer |
| `NXDOMAIN` | Unknown domain name |
| `NOTIMP` | Unsupported record type (only `A` is supported) |
| `FORMERR` | Malformed query |
| `SERVFAIL` | Internal server error |

## Signed fields

The signature covers this canonical string, built by `dns_crypto.canonical_bytes()`:

```text
DNSSIM|version|signature_algorithm|status|transaction_id|nonce|name|record_type|address|ttl|key_id|inception|expiration
```

Example:

```text
DNSSIM|1|RSA-PSS-SHA256|SUCCESS|3f9a...4b5c|a1b2...8f90|www.example.com|A|192.168.1.10|300|7c4f...6c9f|1795996740|1795997100
```

Not signed: `type` (routing), `public_key` (checked against the trust anchor instead), `signature`, `signed_fields` and `error` (display only).

## Cryptography

- RSA-2048 key pair, saved as PEM. The private key is password-encrypted and never leaves the server.
- SHA-256 digest of the canonical string, signed with RSA-PSS (same settings as the course sample).
- `key_id` is the SHA-256 fingerprint of the public key (DER encoded), as 64 hex characters.

## Trust anchor

`python server.py --init-keys` writes the fingerprint to `trust/trust_anchor.txt`. The client gets this file outside the DNS connection and accepts a response only if its `key_id` and `public_key` match it. Unknown keys are always rejected.

## Client checks

Before showing an address, the client checks, in order: transaction ID, nonce, status, question (name and type), record format, trust anchor, signature, and validity period (`inception` to `expiration`). Any failure means the address is rejected.
