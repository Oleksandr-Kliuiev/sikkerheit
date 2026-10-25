"""Offline checks: no ssh-keyscan, login or trust file writes."""
import base64
import hashlib
import unittest

from trust_lab_host import verified_host_key


class HostPinTests(unittest.TestCase):
    def setUp(self):
        self.blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32))
        self.key = base64.b64encode(self.blob).decode()
        self.record = f"[192.168.32.130]:2222 ssh-ed25519 {self.key}"
        self.pin = "SHA256:" + base64.b64encode(hashlib.sha256(self.blob).digest()).decode().rstrip("=")

    def test_matching_console_pin(self):
        self.assertEqual(verified_host_key(self.record, "192.168.32.130", self.pin), self.record)

    def test_network_key_cannot_authorize_itself(self):
        with self.assertRaisesRegex(ValueError, "MISMATCH"):
            verified_host_key(self.record, "192.168.32.130", "SHA256:" + "a" * 43)

    def test_wrong_address_port_and_algorithm(self):
        for bad in (self.record.replace(".130", ".131"), self.record.replace(":2222", ":22"),
                    self.record.replace("ssh-ed25519", "ssh-rsa")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                verified_host_key(bad, "192.168.32.130", self.pin)

    def test_empty_multiple_and_malformed_keys(self):
        for bad in ("", self.record + "\n" + self.record.replace(".130", ".131"),
                    self.record.replace(self.key, "@@@@"), self.record.replace(self.key, "AAAA")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                verified_host_key(bad, "192.168.32.130", self.pin)

    def test_comments_and_duplicate_record(self):
        self.assertEqual(verified_host_key("# banner\n" + self.record + "\n" + self.record, "192.168.32.130", self.pin), self.record)


if __name__ == "__main__":
    unittest.main()
