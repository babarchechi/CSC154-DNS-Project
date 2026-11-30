"""Offline client tests. Run these before adding/running client networking."""

import base64
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import ec, rsa

import client
import dns_crypto as crypto


class ClientValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private, cls.public = crypto.generate_keypair()
        cls.other_private, cls.other_public = crypto.generate_keypair()
        cls.anchor = crypto.fingerprint(cls.public)

    def setUp(self):
        self.now = 1800000000
        self.query = client.make_query("www.example.com")
        # Build the fixture independently of server.py; both ends must agree.
        self.response = {
            "type": "DNS_RESPONSE", "version": 1, "status": "SUCCESS",
            "transaction_id": self.query["transaction_id"], "nonce": self.query["nonce"],
            "name": "www.example.com", "record_type": "A", "address": "192.168.1.10",
            "ttl": 300, "key_id": self.anchor, "signature_algorithm": "RSA-PSS-SHA256",
            "inception": self.now - 60, "expiration": self.now + 300,
            "public_key": crypto.public_key_to_pem(self.public),
            "signed_fields": list(crypto.SIGNED_FIELDS),
        }
        self.resign()

    def resign(self, private=None):
        self.response["signature"] = crypto.sign(private or self.private,
                                                  crypto.canonical_bytes(self.response))

    def validate(self):
        return client.validate_response(self.response, self.query, self.anchor, now=self.now)

    def rejected(self, reason):
        with self.assertRaisesRegex(client.ValidationError, reason):
            self.validate()

    def test_valid_answer(self):
        answer = self.validate()
        self.assertEqual(answer, client.VerifiedAnswer("www.example.com", "A", "192.168.1.10", 300))

    def test_canonical_format_matches_documented_order(self):
        expected = (f'DNSSIM|1|RSA-PSS-SHA256|SUCCESS|{self.query["transaction_id"]}|'
                    f'{self.query["nonce"]}|www.example.com|A|192.168.1.10|300|'
                    f'{self.anchor}|{self.now-60}|{self.now+300}')
        self.assertEqual(crypto.canonical_bytes(self.response), expected.encode())

    def test_modified_name_and_type(self):
        for field, value in [("name", "mail.example.com"), ("record_type", "MX")]:
            with self.subTest(field=field):
                changed = {**self.response, field: value}
                with self.assertRaisesRegex(client.ValidationError, "question mismatch"):
                    client.validate_response(changed, self.query, self.anchor, now=self.now)
                self.assertFalse(crypto.verify(self.public, crypto.canonical_bytes(changed),
                                               self.response["signature"]))

    def test_modified_ip(self):
        self.response["address"] = "10.6.6.6"
        self.rejected("invalid signature")

    def test_other_signed_field_tampering(self):
        for field, value in [("ttl", 301), ("inception", self.now-59),
                             ("expiration", self.now+301)]:
            with self.subTest(field=field):
                with self.assertRaisesRegex(client.ValidationError, "invalid signature"):
                    client.validate_response({**self.response, field: value}, self.query,
                                             self.anchor, now=self.now)

    def test_wrong_key_signature(self):
        self.resign(self.other_private)
        self.rejected("invalid signature")

    def test_key_substitution(self):
        self.response["public_key"] = crypto.public_key_to_pem(self.other_public)
        self.response["key_id"] = crypto.fingerprint(self.other_public)
        self.resign(self.other_private)
        self.rejected("untrusted key")

    def test_substituted_pem_with_original_key_id(self):
        self.response["public_key"] = crypto.public_key_to_pem(self.other_public)
        self.rejected("untrusted key")

    def test_invalid_public_keys(self):
        small = rsa.generate_private_key(public_exponent=65537, key_size=1024).public_key()
        elliptic = ec.generate_private_key(ec.SECP256R1()).public_key()
        for value in [None, "not PEM", "\u2603", crypto.public_key_to_pem(small),
                      crypto.public_key_to_pem(elliptic)]:
            with self.subTest(value=str(value)[:20]):
                self.response["public_key"] = value
                self.rejected("untrusted key")

    def test_corrupted_signature(self):
        sig = bytearray(base64.b64decode(self.response["signature"]))
        sig[0] ^= 1
        self.response["signature"] = base64.b64encode(sig).decode()
        self.rejected("invalid signature")

    def test_bad_signature_encodings(self):
        for value in [None, 1, [], "***", "\u2603", "AA==", self.response["signature"]+"\n"]:
            with self.subTest(value=str(value)[:20]):
                self.response["signature"] = value
                self.rejected("invalid signature")

    def test_unsigned_answer(self):
        del self.response["signature"]
        self.rejected("unsigned response rejected")

    def test_replay_for_new_query(self):
        self.query = client.make_query("www.example.com")
        self.rejected("transaction ID mismatch")

    def test_nonce_mismatch(self):
        self.response["nonce"] = "0"*32
        self.rejected("nonce mismatch")

    def test_malformed_identifiers_fail_cleanly(self):
        for field, reason in [("transaction_id", "transaction ID mismatch"), ("nonce", "nonce mismatch")]:
            for value in [None, [], 1, "\u2603", "A"*32]:
                with self.subTest(field=field, value=value):
                    with self.assertRaisesRegex(client.ValidationError, reason):
                        client.validate_response({**self.response, field: value}, self.query, self.anchor)

    def test_expired_signed_answer(self):
        self.response.update(inception=self.now-500, expiration=self.now-31)
        self.resign()
        self.rejected("stale or not-yet-valid")

    def test_future_signed_answer(self):
        self.response.update(inception=self.now+31, expiration=self.now+300)
        self.resign()
        self.rejected("stale or not-yet-valid")

    def test_clock_skew_boundaries(self):
        for start, end in [(self.now+30, self.now+300), (self.now-300, self.now-30)]:
            with self.subTest(start=start, end=end):
                self.response.update(inception=start, expiration=end)
                self.resign()
                self.validate()

    def test_invalid_validity_intervals(self):
        for start, end in [(self.now, self.now), (self.now, self.now-1),
                           (self.now-1, self.now+3600)]:
            with self.subTest(start=start, end=end):
                self.response.update(inception=start, expiration=end)
                self.resign()
                self.rejected("stale or not-yet-valid")

    def test_boolean_and_malformed_fields(self):
        for field, value in [("ttl", True), ("ttl", -1), ("ttl", 86401),
                             ("address", "192.168.001.10"), ("address", "::1"),
                             ("inception", True), ("expiration", -1),
                             ("signature_algorithm", "SHA1"), ("key_id", "bad")]:
            with self.subTest(field=field, value=value):
                with self.assertRaisesRegex(client.ValidationError, "malformed record"):
                    client.validate_response({**self.response, field: value}, self.query, self.anchor)

    def test_missing_signed_fields(self):
        for field in crypto.SIGNED_FIELDS:
            with self.subTest(field=field):
                changed = dict(self.response)
                del changed[field]
                with self.assertRaises(client.ValidationError):
                    client.validate_response(changed, self.query, self.anchor)

    def test_header_and_unknown_status(self):
        for changed in [[], {**self.response, "type": "DNS_QUERY"},
                        {**self.response, "version": True}, {**self.response, "version": 2},
                        {**self.response, "status": "OTHER"}, {**self.response, "status": []}]:
            with self.subTest(response=str(changed)[:30]):
                with self.assertRaisesRegex(client.ValidationError, "malformed response"):
                    client.validate_response(changed, self.query, self.anchor)

    def test_unsigned_errors_use_local_messages(self):
        for status, message in client.ERROR_MESSAGES.items():
            with self.subTest(status=status):
                self.response.update(status=status, error="attacker text: 10.6.6.6")
                with self.assertRaises(client.ServerResponseError) as caught:
                    self.validate()
                self.assertEqual(str(caught.exception), message)

    def test_signed_fields_list_is_not_trusted(self):
        self.response["signed_fields"] = ["address"]
        self.validate()
        self.response["ttl"] = 301
        self.rejected("invalid signature")

    def test_cli_rejection_never_displays_address(self):
        self.response["address"] = "10.6.6.6"
        def attacked_resolve(*args):
            return self.validate()
        output = io.StringIO()
        with patch.object(client, "resolve", side_effect=attacked_resolve), contextlib.redirect_stdout(output):
            code = client.main(["www.example.com", "--trust-anchor", self.anchor])
        self.assertEqual(code, 1)
        self.assertIn("REJECTED: invalid signature", output.getvalue())
        self.assertNotIn("10.6.6.6", output.getvalue())


class InputAndFramingTests(unittest.TestCase):
    def test_normalization_and_fresh_identifiers(self):
        a, b = client.make_query("WWW.Example.COM.", "a"), client.make_query("www.example.com")
        self.assertEqual(a["name"], "www.example.com")
        self.assertEqual(a["record_type"], "A")
        self.assertNotEqual(a["transaction_id"], b["transaction_id"])
        self.assertNotEqual(a["nonce"], b["nonce"])
        self.assertNotEqual(a["transaction_id"], a["nonce"])

    def test_invalid_names(self):
        for name in ["", "a..b", "www.example.com..", "a|b", "\u2603.com", "a"*64+".com"]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                client.make_query(name)

    def test_invalid_record_type(self):
        with self.assertRaises(ValueError):
            client.make_query("www.example.com", "A|MX")

    def test_trust_anchor_configuration(self):
        anchor = "a"*64
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/"anchor.txt"
            path.write_text(anchor+"\n", encoding="ascii")
            self.assertEqual(client.load_trust_anchor(path=path), anchor)
            self.assertEqual(client.load_trust_anchor(anchor), anchor)
            with self.assertRaises(ValueError):
                client.load_trust_anchor(path=Path(directory)/"missing.txt")
        for value in ["", "A"*64, "a"*63, "\u2603"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                client.load_trust_anchor(value)

    def test_missing_anchor_stops_before_networking(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(client.socket, "create_connection") as connect:
            with contextlib.redirect_stdout(io.StringIO()):
                code = client.main(["www.example.com", "--trust-anchor-file", str(Path(directory)/"missing")])
            self.assertEqual(code, 1)
            connect.assert_not_called()

    def test_json_framing(self):
        self.assertEqual(client.parse_response(b'{"type":"DNS_RESPONSE"}\n'), {"type":"DNS_RESPONSE"})
        for line in [b'{}', b'[]\n', b'\xff\n', b'{bad}\n', b'{}\n{}\n',
                     b'{"a":1,"a":2}\n', b'{"a":NaN}\n', b' '*16384+b'\n']:
            with self.subTest(line=line[:30]), self.assertRaises(client.ValidationError):
                client.parse_response(line)

    def test_exact_size_limit(self):
        line = json.dumps({"padding": "x"*(client.MAX_RESPONSE_BYTES-15)}, separators=(",", ":")).encode()+b'\n'
        self.assertEqual(len(line), client.MAX_RESPONSE_BYTES)
        client.parse_response(line)
        with self.assertRaises(client.ValidationError):
            client.parse_response(b' '+line)


if __name__ == "__main__":
    unittest.main(verbosity=2)
