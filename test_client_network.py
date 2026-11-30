"""Loopback integration tests; no running server or persistent key files needed."""

from concurrent.futures import ThreadPoolExecutor
import contextlib
import io
import socket
import threading
import unittest
from unittest.mock import Mock, patch

import client
import dns_crypto
import server
import test_server


class ClientServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        private, public = dns_crypto.generate_keypair()
        cls.anchor = dns_crypto.fingerprint(public)
        cls.keys = server.ServerKeys(private, cls.anchor, dns_crypto.public_key_to_pem(public))
        cls.records = server.load_records(server.RECORDS_PATH)
        cls.listener = socket.create_server(("127.0.0.1", 0))
        cls.listener.settimeout(0.1)
        cls.port = cls.listener.getsockname()[1]
        cls.stop = threading.Event()
        cls.workers = []
        cls.thread = threading.Thread(target=cls.accept_loop)
        cls.thread.start()

    @classmethod
    def accept_loop(cls):
        while not cls.stop.is_set():
            try:
                conn, addr = cls.listener.accept()
            except socket.timeout:
                continue
            worker = threading.Thread(target=server.handle_client,
                                      args=(conn, addr, cls.records, cls.keys))
            cls.workers.append(worker)
            worker.start()

    @classmethod
    def tearDownClass(cls):
        cls.stop.set()
        cls.thread.join(timeout=2)
        cls.listener.close()
        for worker in cls.workers:
            worker.join(timeout=2)

    def resolve(self, name, record_type="A"):
        return client.resolve(name, record_type, self.anchor, port=self.port)

    def test_both_server_records(self):
        for name, address in [("www.example.com", "192.168.1.10"),
                              ("mail.example.com", "192.168.1.20")]:
            with self.subTest(name=name):
                self.assertEqual(self.resolve(name).address, address)

    def test_multiple_concurrent_clients(self):
        with ThreadPoolExecutor(max_workers=5) as pool:
            answers = list(pool.map(self.resolve, ["www.example.com"]*5))
        self.assertEqual([a.address for a in answers], ["192.168.1.10"]*5)

    def test_unknown_domain_and_unsupported_type(self):
        for name, record_type, reason in [("nope.example.com", "A", "name not found"),
                                          ("www.example.com", "AAAA", "record type not supported")]:
            with self.subTest(name=name, record_type=record_type):
                with self.assertRaisesRegex(client.ServerResponseError, reason):
                    self.resolve(name, record_type)

    def test_cli_success(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = client.main(["WWW.EXAMPLE.COM.", "--port", str(self.port),
                                "--trust-anchor", self.anchor])
        self.assertEqual(code, 0)
        self.assertIn("VERIFIED: www.example.com A 192.168.1.10", output.getvalue())

    def test_cli_unsigned_error(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = client.main(["nope.example.com", "--port", str(self.port),
                                "--trust-anchor", self.anchor])
        self.assertEqual(code, 1)
        self.assertEqual(output.getvalue().strip(), "Error: name not found (unverified)")

    def test_untrusted_server(self):
        with self.assertRaisesRegex(client.ValidationError, "untrusted key"):
            client.resolve("www.example.com", "A", "0"*64, port=self.port)

    def test_existing_server_suite(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(test_server.run_tests("127.0.0.1", self.port, self.anchor), 0)


class ResponseTransportTests(unittest.TestCase):
    """Controlled socket reads exercise framing and total deadline failures."""

    def test_fragmented_json(self):
        sock = Mock()
        sock.recv.side_effect = [b'{"sta', b'tus":"SUCCESS"}', b'\n']
        self.assertEqual(client.receive_response(sock), {"status": "SUCCESS"})

    def test_eof_before_newline(self):
        sock = Mock()
        sock.recv.side_effect = [b'{}', b'']
        with self.assertRaisesRegex(client.ValidationError, "before newline"):
            client.receive_response(sock)

    def test_oversized_response(self):
        sock = Mock()
        sock.recv.side_effect = [b'x'*4096]*4
        with self.assertRaisesRegex(client.ValidationError, "too large"):
            client.receive_response(sock)

    def test_socket_timeout(self):
        sock = Mock()
        sock.recv.side_effect = socket.timeout()
        with self.assertRaisesRegex(client.ValidationError, "timeout"):
            client.receive_response(sock)

    def test_slow_sender_has_total_deadline(self):
        sock = Mock()
        sock.recv.return_value = b' '
        with patch.object(client.time, "monotonic", side_effect=[0, 1, 4, 6]):
            with self.assertRaisesRegex(client.ValidationError, "timeout"):
                client.receive_response(sock)
        self.assertEqual(sock.recv.call_count, 2)

    def test_connection_failure_prints_no_answer(self):
        output = io.StringIO()
        with patch.object(client.socket, "create_connection", side_effect=ConnectionRefusedError()):
            with contextlib.redirect_stdout(output):
                code = client.main(["www.example.com", "--trust-anchor", "a"*64])
        self.assertEqual(code, 1)
        self.assertNotIn("VERIFIED", output.getvalue())
        self.assertIn("ERROR:", output.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
