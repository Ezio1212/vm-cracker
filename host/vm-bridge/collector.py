#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""vm-bridge collector - mTLS heartbeat endpoint with mandatory VMware ownership check.

A VM's vm-agent sends HTTPS POST /heartbeat with its mTLS client certificate
(issued by the local CA via pki.py). The collector accepts the heartbeat only
when ALL of the following hold:

  1. TLS client certificate chains to the local CA (ssl CERT_REQUIRED)
  2. certificate URI SAN carries a vm-id, and body.vm_id equals it
  3. hostcheck.verify_ownership(source IP, vm-id) passes
       vmrun list -> running .vmx -> displayName/stem match
       host ARP table MAC(source IP) in that .vmx's NIC MACs      [MANDATORY]

Accepted VMs are written to the dynamic registry (dynamic_vms.json) with a
TTL; server.py (vm-bridge) serves only non-expired entries from it (no static
inventory, fail-closed). Run with the local CA in pki/ (python pki.py init).

Usage:
    python collector.py [--pki-dir DIR] [--bind 127.0.0.1] [--port 8787]
                        [--ttl 90] [--dynamic PATH] [--vmrun PATH]
"""

import argparse
import getpass
import json
import os
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import hostcheck
import pki

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_PKI_DIR = os.path.join(HERE, "pki")


def default_dynamic_path():
    return os.environ.get("VM_BRIDGE_DYNAMIC") or os.path.join(HERE, "dynamic_vms.json")


def log(*parts):
    print("[vm-bridge-collector]", *parts, file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# dynamic registry (shared file format with server.py)
# ---------------------------------------------------------------------------

class Registry:
    def __init__(self, path, ttl):
        self.path = path
        self.ttl = float(ttl)
        self.lock = threading.Lock()
        self.records = {}
        self._load()

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        except (OSError, ValueError):
            return
        for item in raw.get("vms", []) if isinstance(raw, dict) else []:
            if isinstance(item, dict) and item.get("name"):
                self.records[item["name"]] = item
        self._evict_locked(time.time())

    def _evict_locked(self, now):
        for name in [n for n, r in self.records.items() if float(r.get("expires_at", 0)) <= now]:
            del self.records[name]

    def _save_locked(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"vms": list(self.records.values())}, fh, indent=2, ensure_ascii=False)
        os.replace(tmp, self.path)

    def register(self, record):
        now = time.time()
        with self.lock:
            self._evict_locked(now)
            record = dict(record)
            record["expires_at"] = now + self.ttl
            record["verified"] = "mtls+vmware"
            self.records[record["name"]] = record
            self._save_locked()
        return record

    def evict(self):
        with self.lock:
            before = len(self.records)
            self._evict_locked(time.time())
            if len(self.records) != before:
                self._save_locked()


# ---------------------------------------------------------------------------
# heartbeat handler
# ---------------------------------------------------------------------------

def cert_vm_id(peercert):
    """vm-id from the TLS client certificate URI SAN (urn:vm-bridge:vm:<id>)."""
    if not isinstance(peercert, dict):
        return None
    for item in peercert.get("subjectAltName", ()):
        try:
            kind, value = item
        except (TypeError, ValueError):
            continue
        if kind == "URI" and isinstance(value, str) and value.startswith(pki.VM_URI_PREFIX):
            return value[len(pki.VM_URI_PREFIX):]
    return None


class HeartbeatHandler(BaseHTTPRequestHandler):
    server_version = "vm-bridge-collector"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # quiet; explicit events go to stderr via log()
        pass

    def _json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            return self._json(200, {"ok": True})
        return self._json(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/heartbeat":
            return self._json(404, {"error": "not found"})
        try:
            peercert = self.connection.getpeercert() or {}
        except (OSError, ValueError):
            peercert = {}
        vm_id = cert_vm_id(peercert)
        if not vm_id:
            return self._json(403, {"ok": False, "error": "client certificate has no vm-id"})
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > 64 * 1024:
            return self._json(400, {"ok": False, "error": "missing or oversized body"})
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return self._json(400, {"ok": False, "error": "invalid JSON"})
        if not isinstance(body, dict) or body.get("vm_id") != vm_id:
            return self._json(403, {"ok": False, "error": "vm_id does not match certificate"})

        ip = self.client_address[0]
        try:
            ok, detail = self.server.verify_fn(ip, vm_id)
        except Exception as exc:  # noqa: BLE001 - verification failure must fail closed
            ok, detail = False, "verification error: %r" % (exc,)
        if not ok:
            log("reject %s from %s: %s" % (vm_id, ip, detail))
            return self._json(403, {"ok": False, "error": "VMware ownership check failed"})

        try:
            agent_port = int(body.get("agent_port", 8001))
            mcp_port = int(body.get("mcp_port", 8000))
        except (TypeError, ValueError):
            return self._json(400, {"ok": False, "error": "invalid ports"})
        if not (1 <= agent_port <= 65535 and 1 <= mcp_port <= 65535):
            return self._json(400, {"ok": False, "error": "ports out of range"})

        record = {
            "name": vm_id,
            "host": ip,
            "agent_port": agent_port,
            "mcp_port": mcp_port,
            "auth_key": str(body.get("auth_key") or ""),
        }
        self.server.registry.register(record)
        log("accept %s from %s (%s)" % (vm_id, ip, detail))
        return self._json(200, {"ok": True, "ttl": self.server.ttl})


class CollectorServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, registry, verify_fn, ttl):
        super().__init__(addr, HeartbeatHandler)
        self.registry = registry
        self.verify_fn = verify_fn
        self.ttl = ttl


# ---------------------------------------------------------------------------
# TLS / main
# ---------------------------------------------------------------------------

def build_ssl_context(pki_dir, password_provider=None):
    """Server-side TLS context: bridge server cert + required client cert from our CA."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    password = password_provider() if password_provider else None
    ctx.load_cert_chain(os.path.join(pki_dir, "bridge.crt"),
                        os.path.join(pki_dir, "bridge.key"),
                        password=password or None)
    ctx.load_verify_locations(os.path.join(pki_dir, "ca.crt"))
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def main(argv=None):
    ap = argparse.ArgumentParser(description="vm-bridge mTLS heartbeat collector")
    ap.add_argument("--pki-dir", default=DEFAULT_PKI_DIR)
    ap.add_argument("--bind", default="127.0.0.1", help="listen address (use the host-only adapter IP in production)")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--ttl", type=int, default=90, help="registration TTL in seconds")
    ap.add_argument("--dynamic", default=default_dynamic_path())
    ap.add_argument("--vmrun", default="", help="path to vmrun.exe (default: auto-detect / $VM_BRIDGE_VMRUN)")
    args = ap.parse_args(argv)

    vmrun = args.vmrun or None

    def verify_fn(ip, vm_id):
        return hostcheck.verify_ownership(ip, vm_id, vmx_paths=hostcheck.running_vmx(vmrun))

    if "VM_BRIDGE_PKI_PASSWORD" in os.environ:
        pwd = os.environ["VM_BRIDGE_PKI_PASSWORD"]
    else:
        pwd = getpass.getpass("bridge key passphrase (empty = none): ")

    def password_provider():
        return pwd

    registry = Registry(args.dynamic, args.ttl)
    ctx = build_ssl_context(args.pki_dir, password_provider)
    server = CollectorServer((args.bind, args.port), registry, verify_fn, args.ttl)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    log("listening on https://%s:%d  (ttl=%ds, dynamic=%s)" % (args.bind, args.port, args.ttl, args.dynamic))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
