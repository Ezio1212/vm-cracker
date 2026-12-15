#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests for the vm-bridge self-signed CA / mTLS certificate module."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pki  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID  # noqa: E402


def _read(path):
    with open(path, "rb") as fh:
        return fh.read()


class PkiTest(unittest.TestCase):
    def test_init_and_issue_with_passwords(self):
        with tempfile.TemporaryDirectory() as d:
            pki.init(d, "ca-pass")
            ca = x509.load_pem_x509_certificate(_read(os.path.join(d, "ca.crt")))
            self.assertTrue(ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
            ca_key = _read(os.path.join(d, "ca.key"))
            with self.assertRaises(Exception):
                serialization.load_pem_private_key(ca_key, None)
            serialization.load_pem_private_key(ca_key, b"ca-pass")

            out = pki.issue_client(d, "vm-a", "ca-pass", "vm-pass")
            cert = x509.load_pem_x509_certificate(_read(out["cert"]))
            cert.verify_directly_issued_by(ca)
            self.assertEqual(pki.client_vm_id(cert), "vm-a")
            eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            self.assertIn(ExtendedKeyUsageOID.CLIENT_AUTH, list(eku))
            key = _read(out["key"])
            with self.assertRaises(Exception):
                serialization.load_pem_private_key(key, None)
            serialization.load_pem_private_key(key, b"vm-pass")

    def test_empty_password_allowed(self):
        with tempfile.TemporaryDirectory() as d:
            pki.init(d, "", ["192.0.2.10"])
            serialization.load_pem_private_key(_read(os.path.join(d, "ca.key")), None)
            out = pki.issue_client(d, "vm-b", "", "")
            serialization.load_pem_private_key(_read(out["key"]), None)
            ca = x509.load_pem_x509_certificate(_read(os.path.join(d, "ca.crt")))
            srv = x509.load_pem_x509_certificate(_read(os.path.join(d, "bridge.crt")))
            srv.verify_directly_issued_by(ca)
            san = srv.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            self.assertIn("vm-bridge", san.get_values_for_type(x509.DNSName))
            self.assertIn("192.0.2.10", [str(ip) for ip in san.get_values_for_type(x509.IPAddress)])

    def test_invalid_vm_id_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            pki.init(d, "")
            with self.assertRaises(ValueError):
                pki.issue_client(d, "../x", "", "")

    def test_cli_noninteractive_via_env(self):
        with tempfile.TemporaryDirectory() as d:
            old = os.environ.get("VM_BRIDGE_PKI_PASSWORD")
            os.environ["VM_BRIDGE_PKI_PASSWORD"] = "secret"
            try:
                self.assertEqual(pki.main(["init", "--dir", d]), 0)
                self.assertEqual(pki.main(["issue", "vm-c", "--dir", d]), 0)
            finally:
                if old is None:
                    os.environ.pop("VM_BRIDGE_PKI_PASSWORD", None)
                else:
                    os.environ["VM_BRIDGE_PKI_PASSWORD"] = old
            self.assertTrue(os.path.isfile(os.path.join(d, "clients", "vm-c.crt")))
            self.assertTrue(os.path.isfile(os.path.join(d, "clients", "vm-c.key")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
