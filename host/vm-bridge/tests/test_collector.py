#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""End-to-end tests for the mTLS heartbeat collector and dynamic registry merge."""

import http.client
import json
import os
import ssl
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pki  # noqa: E402
import collector  # noqa: E402
import server  # noqa: E402


class CollectorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.pki_dir = os.path.join(cls.tmp.name, "pki")
        pki.init(cls.pki_dir, "")
        pki.issue_client(cls.pki_dir, "vm-a", "", "")
        pki.issue_client(cls.pki_dir, "vm-b", "", "")
        cls.dyn_path = os.path.join(cls.tmp.name, "dynamic_vms.json")
        cls.registry = collector.Registry(cls.dyn_path, 60)

        def verify_fn(ip, vm_id):
            if vm_id == "vm-a" and ip == "127.0.0.1":
                return True, "vmx=vm-a.vmx mac=001b213c4d5e"
            return False, "not this host's VM"

        cls.server = collector.CollectorServer(("127.0.0.1", 0), cls.registry, verify_fn, 60)
        cls.port = cls.server.server_address[1]
        ctx = collector.build_ssl_context(cls.pki_dir, None)
        cls.server.socket = ctx.wrap_socket(cls.server.socket, server_side=True)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def _client_ctx(self, vm_name):
        ctx = ssl.create_default_context(cafile=os.path.join(self.pki_dir, "ca.crt"))
        if vm_name:
            cdir = os.path.join(self.pki_dir, "clients")
            ctx.load_cert_chain(os.path.join(cdir, vm_name + ".crt"),
                                os.path.join(cdir, vm_name + ".key"))
        return ctx

    def _post(self, vm_name, body):
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=self._client_ctx(vm_name), timeout=10)
        data = json.dumps(body).encode("utf-8")
        conn.request("POST", "/heartbeat", body=data, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        payload = resp.read().decode("utf-8", "replace")
        conn.close()
        return resp.status, payload

    def test_01_valid_heartbeat_registers(self):
        status, payload = self._post("vm-a", {"vm_id": "vm-a", "agent_port": 8001, "mcp_port": 8000, "auth_key": "k1"})
        self.assertEqual(status, 200, payload)
        with open(self.dyn_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        rec = [r for r in data["vms"] if r["name"] == "vm-a"][0]
        self.assertEqual(rec["host"], "127.0.0.1")
        self.assertEqual(rec["verified"], "mtls+vmware")
        self.assertGreater(rec["expires_at"], time.time())

    def test_02_vm_id_must_match_certificate(self):
        status, _ = self._post("vm-a", {"vm_id": "vm-b"})
        self.assertEqual(status, 403)

    def test_03_failed_vmware_check_is_rejected(self):
        status, payload = self._post("vm-b", {"vm_id": "vm-b", "agent_port": 8001, "mcp_port": 8000})
        self.assertEqual(status, 403)
        self.assertIn("VMware ownership", payload)
        with open(self.dyn_path, "r", encoding="utf-8") as fh:
            names = [r["name"] for r in json.load(fh)["vms"]]
        self.assertNotIn("vm-b", names)

    def test_04_client_certificate_required(self):
        try:
            status, _ = self._post(None, {"vm_id": "vm-a"})
        except (ssl.SSLError, OSError, http.client.HTTPException):
            return  # handshake rejected: expected
        self.fail("heartbeat without a client certificate was accepted: HTTP %s" % status)

    def test_05_bridge_reads_dynamic_registry_only(self):
        dyn = os.path.join(self.tmp.name, "dyn.json")
        now = time.time()
        with open(dyn, "w", encoding="utf-8") as fh:
            json.dump({"vms": [
                {"name": "vm-live", "host": "192.0.2.10", "agent_port": 8001, "mcp_port": 8000, "expires_at": now + 60},
                {"name": "vm-old", "host": "192.0.2.11", "agent_port": 8001, "mcp_port": 8000, "expires_at": now - 60},
            ]}, fh)
        vms = server.load_vms(dyn)
        self.assertEqual(list(vms), ["vm-live"])
        self.assertEqual(vms["vm-live"].host, "192.0.2.10")
        # expired-only registry is rejected (fail-closed)
        dead = os.path.join(self.tmp.name, "dead.json")
        with open(dead, "w", encoding="utf-8") as fh:
            json.dump({"vms": [{"name": "vm-old", "host": "192.0.2.11", "expires_at": now - 60}]}, fh)
        with self.assertRaises(server.BridgeError):
            server.load_vms(dead)
        # missing registry is rejected (fail-closed)
        with self.assertRaises(server.BridgeError):
            server.load_vms(os.path.join(self.tmp.name, "missing.json"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
