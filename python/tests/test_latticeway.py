"""End-to-end tests of the Python bindings over real QUIC on loopback."""

import json
import os
import tempfile
import threading
import unittest

import latticeway


class LatticewayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = cls.tmp.name
        cls.server_cfg, cls.server_peer, fp = latticeway.server_init(
            os.path.join(root, "gw"), "gw-py", "127.0.0.1:0", "127.0.0.1:1", insecure_no_passphrase=True
        )
        assert len(fp) == 64
        cls.client_cfg, cls.client_peer, request = latticeway.client_init(
            os.path.join(root, "client"), "py-client", insecure_no_passphrase=True
        )
        capsule = os.path.join(root, "capsule.json")
        assert latticeway.approve(cls.server_cfg, request, ["ztop"], capsule) == cls.client_peer
        name, _addr, server_peer = latticeway.import_capsule(cls.client_cfg, capsule)
        assert name == "gw-py" and server_peer == cls.server_peer
        cls.gateway = latticeway.Gateway(cls.server_cfg)

    @classmethod
    def tearDownClass(cls):
        cls.gateway.stop()
        cls.tmp.cleanup()

    def connect(self):
        return latticeway.Client(self.client_cfg, server_addr=self.gateway.address)

    def test_version(self):
        self.assertRegex(latticeway.version(), r"^\d+\.\d+\.\d+")

    def test_ping(self):
        with self.connect() as c:
            self.assertEqual(len(c.session_id()), 32)
            rtt, trust = c.ping()
            self.assertGreater(rtt, 0.0)
            self.assertGreater(trust, 0.0)

    def test_send_file(self):
        src = os.path.join(self.tmp.name, "report.txt")
        with open(src, "wb") as f:
            f.write(b"quarterly figures\n" * 5000)
        with self.connect() as c:
            r = c.send_file(src)
        self.assertTrue(r["accepted"], r["message"])
        self.assertEqual(r["bytes"], 18 * 5000)

    def test_rejected_file(self):
        src = os.path.join(self.tmp.name, "macro.ps1")
        with open(src, "w") as f:
            f.write("Write-Host hi")
        with self.connect() as c:
            r = c.send_file(src)
        self.assertFalse(r["accepted"])

    def test_threads_share_one_client(self):
        errors = []
        with self.connect() as c:
            def work():
                try:
                    for _ in range(5):
                        c.ping()
                except Exception as e:  # noqa: BLE001
                    errors.append(e)
            threads = [threading.Thread(target=work) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(errors, [])

    def test_errors_are_python_exceptions(self):
        with self.assertRaises(RuntimeError):
            latticeway.Client(os.path.join(self.tmp.name, "missing.toml"))
        with self.assertRaises(RuntimeError):
            latticeway.revoke(self.server_cfg, "not-a-peer-id")

    def test_zz_audit_and_revocation(self):
        latticeway.revoke(self.server_cfg, self.client_peer, "test")
        with self.assertRaises(RuntimeError):
            self.connect()
        self.assertGreaterEqual(latticeway.verify_audit(self.server_cfg), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
