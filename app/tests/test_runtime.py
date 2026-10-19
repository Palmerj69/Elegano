"""Startup refuses a Python without TLS 1.3 (for example Apple's LibreSSL 2.8.3 build)."""
import ssl
import unittest
from unittest import mock

from elegana import wire


class RuntimeTests(unittest.TestCase):
    def test_refuses_without_tls13(self):
        with mock.patch.object(ssl, "HAS_TLSv1_3", False):
            with self.assertRaises(SystemExit) as e:
                wire.require_tls13()
        self.assertIn("no TLS 1.3 support", str(e.exception))

    def test_accepts_with_tls13(self):
        with mock.patch.object(ssl, "HAS_TLSv1_3", True):
            wire.require_tls13()


if __name__ == "__main__":
    unittest.main()
