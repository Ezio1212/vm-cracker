#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""VMware ownership check for vm-bridge heartbeat registration.

Given a heartbeat's source IP and the vm-id taken from its mTLS client
certificate, prove the sender is a VM that was created on THIS host:

  1. `vmrun list`                       -> .vmx paths of running local VMs
  2. parse each .vmx                    -> displayName / file stem + NIC MACs
  3. host ARP / neighbour table         -> MAC of the source IP
  4. require: vm-id matches a running .vmx (displayName or file stem)
              AND arp(source IP) is one of that .vmx's NIC MACs

This is always required on top of mTLS (never optional): the certificate
proves *which identity*, this check proves *which machine*.
"""

import os
import re
import shutil
import subprocess

_VMX_MAC_RE = re.compile(
    r'^\s*ethernet\d+\.(?:address|generatedAddress)\s*=\s*"([^"]+)"', re.I | re.M)
_DISPLAY_RE = re.compile(r'^\s*displayName\s*=\s*"([^"]*)"', re.I | re.M)
_ARP_RE = re.compile(
    r'(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})')
_NEIGH_RE = re.compile(
    r'(\d{1,3}(?:\.\d{1,3}){3})\s+.*?lladdr\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})')

VMX_PATH_RE = re.compile(r'^[A-Za-z]:[\\/].*\.vmx$', re.I)


def norm_mac(mac):
    return re.sub(r'[^0-9a-f]', '', mac.lower())


def parse_vmx_text(text):
    """Return {'display_name': str, 'macs': set(normalized lower hex)}."""
    macs = set()
    for raw in _VMX_MAC_RE.findall(text):
        m = norm_mac(raw)
        if len(m) == 12:
            macs.add(m)
    found = _DISPLAY_RE.search(text)
    return {"display_name": found.group(1).strip() if found else "", "macs": macs}


def parse_arp(text):
    """ip -> normalized MAC from Windows `arp -a` or Linux `ip neigh` output."""
    table = {}
    for ip, mac in _ARP_RE.findall(text) + _NEIGH_RE.findall(text):
        table[ip] = norm_mac(mac)
    return table


def vmx_names(vmx_path, parsed):
    names = {os.path.splitext(os.path.basename(vmx_path))[0]}
    if parsed.get("display_name"):
        names.add(parsed["display_name"])
    return names


def slug_name(name):
    """Canonical slug form: 'Windows 11 x64' -> 'windows-11-x64' (matches vm-id rules)."""
    return re.sub(r'[^a-z0-9]+', '-', str(name).strip().lower()).strip('-')


def find_vmrun():
    for env in ("VM_BRIDGE_VMRUN", "VMWARE_VMRUN"):
        p = os.environ.get(env)
        if p and os.path.isfile(p):
            return p
    found = shutil.which("vmrun") or shutil.which("vmrun.exe")
    if found:
        return found
    for cand in (r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe",
                 r"C:\Program Files\VMware\VMware Workstation\vmrun.exe"):
        if os.path.isfile(cand):
            return cand
    raise RuntimeError("vmrun.exe not found; set VM_BRIDGE_VMRUN to its full path")


def running_vmx(vmrun=None):
    """Paths of VMs currently running on this host (vmrun list)."""
    vmrun = vmrun or find_vmrun()
    cp = subprocess.run([vmrun, "list"], capture_output=True, timeout=30)
    text = cp.stdout.decode("utf-8", "replace") + "\n" + cp.stderr.decode("utf-8", "replace")
    if cp.returncode != 0:
        raise RuntimeError("vmrun list failed (%d): %s" % (cp.returncode, text.strip()[:200]))
    if re.search(r'Total running VMs:\s*0\b', text, re.I):
        return []
    paths = []
    for line in text.splitlines():
        cand = line.strip().strip('"')
        if VMX_PATH_RE.match(cand):
            paths.append(cand)
    return paths


def arp_table():
    """Current host ARP / neighbour table as {ip: normalized MAC}."""
    if os.name == "nt":
        cp = subprocess.run(["arp", "-a"], capture_output=True, timeout=15)
        text = cp.stdout.decode("mbcs", "replace")
    else:
        cp = subprocess.run(["ip", "neigh"], capture_output=True, timeout=15)
        text = cp.stdout.decode("utf-8", "replace")
    return parse_arp(text)


def verify_ownership(ip, vm_id, vmx_paths=None, arp=None):
    """Return (ok: bool, detail: str). `vmx_paths` / `arp` injectable for tests."""
    vmx_paths = list(vmx_paths) if vmx_paths is not None else running_vmx()
    arp = dict(arp) if arp is not None else arp_table()

    vm_id_l = str(vm_id).strip().lower()
    mac = arp.get(ip)
    for path in vmx_paths:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                parsed = parse_vmx_text(fh.read())
        except OSError:
            continue
        names = {n.lower() for n in vmx_names(path, parsed)}
        names |= {slug_name(n) for n in names}
        if vm_id_l not in names and slug_name(vm_id) not in names:
            continue
        if mac is None:
            return False, "source IP %s has no ARP entry" % ip
        if not parsed["macs"]:
            return False, "%s has no NIC MAC in .vmx" % os.path.basename(path)
        if mac in parsed["macs"]:
            return True, "vmx=%s mac=%s" % (os.path.basename(path), mac)
        return False, "source MAC %s is not a NIC of %s" % (mac, os.path.basename(path))
    return False, "no running VM on this host matches vm-id %r" % vm_id


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 3:
        print("usage: hostcheck.py <source-ip> <vm-id>")
        sys.exit(2)
    ok, detail = verify_ownership(sys.argv[1], sys.argv[2])
    print(("OK   " if ok else "FAIL ") + detail)
    sys.exit(0 if ok else 1)
