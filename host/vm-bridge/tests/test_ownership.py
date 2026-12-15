#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests for the mandatory VMware ownership check (hostcheck.py)."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import hostcheck  # noqa: E402

VMX_TEXT = (
    'displayName = "vm-a"\n'
    'ethernet0.addressType = "static"\n'
    'ethernet0.address = "00:1B:21:3C:4D:5E"\n'
    'ethernet0.generatedAddress = "00:0c:29:11:22:33"\n'
)
ARP_TEXT = (
    "\nInterface: 192.0.2.1 --- 0x8\n"
    "  Internet Address      Physical Address      Type\n"
    "  192.0.2.10            00-1b-21-3c-4d-5e     动态\n"
    "  192.0.2.20            00-0c-29-aa-bb-cc     动态\n"
)
NEIGH_TEXT = "192.0.2.10 dev eth0 lladdr 00:1b:21:3c:4d:5e REACHABLE\n"


class HostcheckTest(unittest.TestCase):
    def test_parse_arp_windows_and_linux(self):
        table = hostcheck.parse_arp(ARP_TEXT)
        self.assertEqual(table["192.0.2.10"], "001b213c4d5e")
        self.assertEqual(hostcheck.parse_arp(NEIGH_TEXT)["192.0.2.10"], "001b213c4d5e")

    def test_parse_vmx(self):
        parsed = hostcheck.parse_vmx_text(VMX_TEXT)
        self.assertEqual(parsed["display_name"], "vm-a")
        self.assertEqual(parsed["macs"], {"001b213c4d5e", "000c29112233"})

    def _write_vmx(self, d, filename="vm-a.vmx"):
        path = os.path.join(d, filename)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(VMX_TEXT)
        return path

    def test_verify_ok(self):
        with tempfile.TemporaryDirectory() as d:
            vmx = self._write_vmx(d)
            ok, detail = hostcheck.verify_ownership("192.0.2.10", "vm-a", [vmx], hostcheck.parse_arp(ARP_TEXT))
            self.assertTrue(ok, detail)
            # vm-id also matches displayName when file stem differs
            other = self._write_vmx(d, "Windows 11 x64.vmx")
            ok, detail = hostcheck.verify_ownership("192.0.2.10", "VM-A", [other], hostcheck.parse_arp(ARP_TEXT))
            self.assertTrue(ok, detail)
            # slug vm-id matches the VM's displayName / file stem
            ok, detail = hostcheck.verify_ownership("192.0.2.10", "windows-11-x64", [other], hostcheck.parse_arp(ARP_TEXT))
            self.assertTrue(ok, detail)

    def test_verify_rejects_wrong_vm_ip_mac_arp(self):
        with tempfile.TemporaryDirectory() as d:
            vmx = self._write_vmx(d)
            arp = hostcheck.parse_arp(ARP_TEXT)
            self.assertFalse(hostcheck.verify_ownership("192.0.2.20", "vm-a", [vmx], arp)[0])
            self.assertFalse(hostcheck.verify_ownership("192.0.2.99", "vm-a", [vmx], arp)[0])
            self.assertFalse(hostcheck.verify_ownership("192.0.2.10", "vm-b", [vmx], arp)[0])
            self.assertFalse(hostcheck.verify_ownership("192.0.2.10", "vm-a", [], arp)[0])

    def test_verify_requires_vmx_macs(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "vm-a.vmx")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write('displayName = "vm-a"\n')
            ok, _ = hostcheck.verify_ownership("192.0.2.10", "vm-a", [path], hostcheck.parse_arp(ARP_TEXT))
            self.assertFalse(ok)

    def test_running_vmx_parses_vmrun_output(self):
        sample = ("Total running VMs: 2\r\n"
                  "D:\\VMs\\vm-a\\vm-a.vmx\r\n"
                  "E:\\VMs\\Windows 11 x64.vmx\r\n")
        import re
        paths = [l.strip().strip('"') for l in sample.splitlines() if hostcheck.VMX_PATH_RE.match(l.strip().strip('"'))]
        self.assertEqual(len(paths), 2)
        self.assertIn(r"D:\VMs\vm-a\vm-a.vmx", paths)
        self.assertTrue(re.search(r'Total running VMs:\s*0\b', "Total running VMs: 0", re.I))


if __name__ == "__main__":
    unittest.main(verbosity=2)
