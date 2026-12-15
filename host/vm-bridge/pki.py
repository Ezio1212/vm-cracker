#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""vm-bridge PKI - a self-signed CA for mutual-TLS identities.

Files live under pki/ next to this script (override with --dir):

    pki/ca.crt, pki/ca.key              self-signed CA (path length 0)
    pki/bridge.crt, pki/bridge.key      bridge TLS server cert (SAN: vm-bridge, localhost, 127.0.0.1)
    pki/clients/<vm-id>.crt, .key       per-VM mTLS client cert (URI SAN urn:vm-bridge:vm:<vm-id>)

Passwords (deployment-time prompt, empty allowed = key stored unencrypted):

  init   prompts for the CA key passphrase
  issue  prompts for that VM's client key passphrase

The passphrase only encrypts private-key files at rest (PEM, PKCS#8,
best available cipher). It is NOT an authentication factor: mTLS proves
identity with the certificate's private key, never with this passphrase.

Non-interactive use: set VM_BRIDGE_PKI_PASSWORD (may be empty) and the
prompt is skipped.

Usage:
    python pki.py init  [--dir PATH] [--ip HOST_ONLY_IP ...]
    python pki.py issue <vm-id> [--dir PATH]
"""

import argparse
import datetime
import getpass
import ipaddress
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ORG = "vm-bridge"
CA_NAME = "vm-bridge-ca"
SERVER_NAME = "vm-bridge"
VM_URI_PREFIX = "urn:vm-bridge:vm:"


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _prompt_password(label):
    env = os.environ.get("VM_BRIDGE_PKI_PASSWORD")
    if env is not None:
        return env
    return getpass.getpass("%s (empty = no encryption): " % label)


def _serialize_key(key, password):
    encryption = (serialization.BestAvailableEncryption(password.encode("utf-8"))
                  if password else serialization.NoEncryption())
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8, encryption)


def _serialize_cert(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def _read(path):
    with open(path, "rb") as fh:
        return fh.read()


def _write(path, data, private=False):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    if private:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _name(common_name):
    return x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])


def _new_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def _build_cert(ca_cert, ca_key, subject_cn, public_key, days, is_ca,
                key_usage, eku_oid, san):
    builder = (x509.CertificateBuilder()
               .subject_name(_name(subject_cn))
               .issuer_name(ca_cert.subject if ca_cert else _name(subject_cn))
               .public_key(public_key)
               .serial_number(x509.random_serial_number())
               .not_valid_before(_now() - datetime.timedelta(minutes=5))
               .not_valid_after(_now() + datetime.timedelta(days=days))
               .add_extension(x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None),
                              critical=True)
               .add_extension(key_usage, critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False))
    if eku_oid is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage([eku_oid]), critical=False)
    if san is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
    if ca_cert is not None:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
    return builder.sign(ca_key if ca_key is not None else public_key, hashes.SHA256())


def _key_usage(ca=False, server=False):
    return x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=server,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=ca,
        crl_sign=ca,
        encipher_only=False,
        decipher_only=False,
    )


def _vm_id_ok(vm_id):
    return bool(vm_id) and all(c.isalnum() or c in "-_." for c in vm_id)


# ---------------------------------------------------------------------------
# public operations
# ---------------------------------------------------------------------------

def init(dir_path, password, extra_ips=()):
    """Create the self-signed CA and the bridge server certificate.

    extra_ips: additional IP SANs for the bridge server cert (e.g. the
    host-only adapter address the collector listens on).
    """
    os.makedirs(dir_path, exist_ok=True)
    ca_key = _new_key()
    ca_cert = _build_cert(None, ca_key, CA_NAME, ca_key.public_key(), 3650, True,
                          _key_usage(ca=True), None, None)
    _write(os.path.join(dir_path, "ca.key"), _serialize_key(ca_key, password), private=True)
    _write(os.path.join(dir_path, "ca.crt"), _serialize_cert(ca_cert))

    srv_key = _new_key()
    san_ips = ["127.0.0.1"]
    for extra in extra_ips:
        extra = str(extra).strip()
        if extra and extra not in san_ips:
            san_ips.append(extra)
    san = x509.SubjectAlternativeName(
        [x509.DNSName(SERVER_NAME), x509.DNSName("localhost")] +
        [x509.IPAddress(ipaddress.ip_address(ip)) for ip in san_ips])
    srv_cert = _build_cert(ca_cert, ca_key, SERVER_NAME, srv_key.public_key(), 825, False,
                           _key_usage(server=True), ExtendedKeyUsageOID.SERVER_AUTH, san)
    _write(os.path.join(dir_path, "bridge.key"), _serialize_key(srv_key, password), private=True)
    _write(os.path.join(dir_path, "bridge.crt"), _serialize_cert(srv_cert))
    return {
        "ca_cert": os.path.join(dir_path, "ca.crt"),
        "ca_key": os.path.join(dir_path, "ca.key"),
        "server_cert": os.path.join(dir_path, "bridge.crt"),
        "server_key": os.path.join(dir_path, "bridge.key"),
    }


def issue_client(dir_path, vm_id, ca_password, client_password):
    """Issue an mTLS client certificate for one VM, signed by the local CA."""
    if not _vm_id_ok(vm_id):
        raise ValueError("invalid vm-id %r (allowed: letters, digits, - _ .)" % vm_id)
    ca_cert = x509.load_pem_x509_certificate(_read(os.path.join(dir_path, "ca.crt")))
    ca_key = serialization.load_pem_private_key(
        _read(os.path.join(dir_path, "ca.key")),
        password=ca_password.encode("utf-8") if ca_password else None)
    key = _new_key()
    san = x509.SubjectAlternativeName([x509.UniformResourceIdentifier(VM_URI_PREFIX + vm_id)])
    cert = _build_cert(ca_cert, ca_key, vm_id, key.public_key(), 365, False,
                       _key_usage(), ExtendedKeyUsageOID.CLIENT_AUTH, san)
    cdir = os.path.join(dir_path, "clients")
    cert_path = os.path.join(cdir, vm_id + ".crt")
    key_path = os.path.join(cdir, vm_id + ".key")
    _write(key_path, _serialize_key(key, client_password), private=True)
    _write(cert_path, _serialize_cert(cert))
    return {"cert": cert_path, "key": key_path}


def client_vm_id(cert):
    """Return the vm-id carried in a client certificate's URI SAN, or None."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        for uri in san.get_values_for_type(x509.UniformResourceIdentifier):
            if uri.startswith(VM_URI_PREFIX):
                return uri[len(VM_URI_PREFIX):]
    except x509.ExtensionNotFound:
        pass
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(description="vm-bridge self-signed CA / mTLS certs")
    ap.add_argument("command", choices=["init", "issue"])
    ap.add_argument("vm_id", nargs="?")
    ap.add_argument("--dir", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "pki"))
    ap.add_argument("--ip", action="append", default=[],
                    help="extra IP SAN for the bridge server cert (repeatable), e.g. the host-only adapter IP")
    args = ap.parse_args(argv)

    if args.command == "init":
        pwd = _prompt_password("CA key passphrase")
        out = init(args.dir, pwd, args.ip)
        print("CA created: %s" % out["ca_cert"])
        print("server cert: %s" % out["server_cert"])
        return 0

    if not args.vm_id:
        ap.error("issue requires <vm-id>")
    ca_pwd = _prompt_password("CA key passphrase")
    cli_pwd = _prompt_password("client key passphrase for %s" % args.vm_id)
    out = issue_client(args.dir, args.vm_id, ca_pwd, cli_pwd)
    print("client cert: %s" % out["cert"])
    print("client key : %s" % out["key"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
