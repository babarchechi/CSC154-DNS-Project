# Two-minute video outline (iesa)

Prepare three PowerShell terminals in this directory, all with `.venv` active.
Generate the server keys once before recording and run the offline tests first.
Keep passwords and private-key contents off screen. Use one machine so both clients
can read the already provisioned `trust/trust_anchor.txt`.

| Time | Action | What to explain |
| --- | --- | --- |
| 0:00-0:20 | Terminal 1: `python server.py` (enter the password before recording, if needed) | The server loads two DNS records and a private signing key. It prints the public-key fingerprint and signed-field list. |
| 0:20-0:45 | Terminal 2: `python client.py www.example.com` | The client checks its configured trust anchor, query identifiers, record, signature, and validity before printing the verified address. |
| 0:45-1:05 | Terminal 3: `python client.py mail.example.com` | A second client gets the second signed record. Show the corresponding server log entries. |
| 1:05-1:20 | Terminal 2: `python client.py nope.example.com` | Unknown names produce an unverified error and no address. |
| 1:20-1:45 | Terminal 2: run the two security tests below | The tests change a signed IP and substitute an attacker key. Both must be rejected by the actual client validator. `ok` means the expected rejection occurred. |
| 1:45-2:00 | Brief closing explanation | RSA-PSS/SHA-256 authenticates answers; fresh identifiers resist replay; timestamps reject stale answers. This is a simulation with one pinned key. |

Security-test commands (no server connection involved):

```powershell
python -m unittest -v test_client.ClientValidationTests.test_modified_ip test_client.ClientValidationTests.test_key_substitution
```

For a separate concurrent-client check:

```powershell
python -m unittest -v test_client_network.ClientServerTests.test_multiple_concurrent_clients
```

The concurrent test uses a temporary independent loopback server. Distinguish this
from the two live client terminals shown earlier.

Describe the operations as signing and verification. The assignment's references to
encryption/decryption conflict with its main requirements; obtain instructor
confirmation before final recording. This outline is not a recorded video.
