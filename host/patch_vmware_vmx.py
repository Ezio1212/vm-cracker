#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
patch_vmware_vmx.py

In-place, same-length replacement of the NVMe model string inside VMware's
vmware-vmx.exe so the guest's \\\\.\\PhysicalDrive0 reports a realistic
STORAGE_DEVICE_DESCRIPTOR.ProductId instead of "VMware Virtual NVMe Disk".

Why this and not a .vmx key:
    nvme0.model / nvme0.serialNumber / nvme0.serial are not honoured by the
    VMware NVMe controller for the device descriptor. The only reliable way
    is to change the string in the binary itself.

How it works:
    1. Scan vmware-vmx.exe for the ASCII string "VMware Virtual NVMe Disk".
    2. Overwrite every occurrence with a same-length model string
       (default: "Samsung SSD 990 PRO 2TB", 23 bytes).
    3. Keep a one-time backup next to the executable (*.bak_nvme).

Tested with VMware Workstation 17.x (x64 vmware-vmx.exe). The string is
located by content, so no hard-coded file offset is used. If a future
VMware build changes the string layout, the script fails loudly instead of
corrupting the binary.

Requirements:
    - Run as Administrator (Program Files is writable only elevated).
    - Close all VMware VMs / the VMware UI before applying or restoring.

Usage:
    python patch_vmware_vmx.py --check   [--exe PATH]
    python patch_vmware_vmx.py --apply   [--exe PATH] [--model "My Model"]
    python patch_vmware_vmx.py --restore [--exe PATH]

Default --exe: the first existing path from a list of standard VMware
Workstation locations. Pass --exe if you installed VMware elsewhere.
"""

import argparse
import os
import shutil
import sys

OLD = b"VMware Virtual NVMe Disk"
NEW = b"Samsung SSD 990 PRO 2TB"  # exactly 23 bytes, same as OLD

DEFAULT_EXES = [
    r"C:\Program Files (x86)\VMware\VMware Workstation\x64\vmware-vmx.exe",
    r"C:\Program Files\VMware\VMware Workstation\x64\vmware-vmx.exe",
    r"C:\Program Files (x86)\VMware\VMware Player\x64\vmware-vmx.exe",
]
BACKUP_SUFFIX = ".bak_nvme"


def find_all(data: bytes, needle: bytes):
    offsets, start = [], 0
    while True:
        i = data.find(needle, start)
        if i < 0:
            return offsets
        offsets.append(i)
        start = i + 1


def resolve_exe(exe_arg: str) -> str:
    if exe_arg:
        return exe_arg
    for p in DEFAULT_EXES:
        if os.path.isfile(p):
            return p
    sys.exit("ERROR: vmware-vmx.exe not found in standard paths. Use --exe PATH.")


def do_check(exe: str, model: bytes):
    data = open(exe, "rb").read()
    old_hits = find_all(data, OLD)
    new_hits = find_all(data, model)
    print("exe : %s (%d bytes)" % (exe, len(data)))
    print("old : %r  occurrences=%d  offsets=%s"
          % (OLD.decode(), len(old_hits), [hex(x) for x in old_hits]))
    print("new : %r  occurrences=%d  offsets=%s"
          % (model.decode(), len(new_hits), [hex(x) for x in new_hits]))
    if old_hits and not new_hits:
        print("status: UNPATCHED")
    elif new_hits and not old_hits:
        print("status: PATCHED")
    elif old_hits and new_hits:
        print("status: MIXED (both strings present) - inspect before applying")
    else:
        print("status: NEITHER (unknown binary layout / different VMware build)")
    print("backup: %s" % ("present" if os.path.isfile(exe + BACKUP_SUFFIX) else "absent"))
    return 0


def do_apply(exe: str, model: bytes):
    if len(model) != len(OLD):
        sys.exit("ERROR: replacement must be exactly %d bytes, got %d (%r)."
                 % (len(OLD), len(model), model))
    try:
        data = bytearray(open(exe, "rb").read())
    except PermissionError:
        sys.exit("ERROR: cannot read %s - run as Administrator." % exe)

    old_hits = find_all(bytes(data), OLD)
    if not old_hits:
        if find_all(bytes(data), model):
            print("Already patched (%d occurrence(s)). Nothing to do."
                  % len(find_all(bytes(data), model)))
            return 0
        sys.exit("ERROR: target string %r not found. Different VMware build?" % OLD.decode())

    bak = exe + BACKUP_SUFFIX
    if not os.path.isfile(bak):
        try:
            shutil.copy2(exe, bak)
        except PermissionError:
            sys.exit("ERROR: cannot create backup %s - run as Administrator." % bak)
        print("backup: %s" % bak)
    else:
        print("backup: %s (existing, kept)" % bak)

    for off in old_hits:
        data[off:off + len(OLD)] = model
    try:
        with open(exe, "wb") as f:
            f.write(data)
    except PermissionError:
        sys.exit("ERROR: cannot write %s - close VMware and run as Administrator." % exe)

    # verify
    verify = open(exe, "rb").read()
    left_old = find_all(verify, OLD)
    hits_new = find_all(verify, model)
    if left_old or len(hits_new) != len(old_hits):
        sys.exit("ERROR: verification failed (old left=%d, new found=%d). Restore from %s"
                 % (len(left_old), len(hits_new), bak))
    print("patched %d occurrence(s) at %s -> %r"
          % (len(old_hits), [hex(x) for x in old_hits], model.decode()))
    return 0


def do_restore(exe: str):
    bak = exe + BACKUP_SUFFIX
    if not os.path.isfile(bak):
        sys.exit("ERROR: backup %s not found." % bak)
    try:
        shutil.copy2(bak, exe)
    except PermissionError:
        sys.exit("ERROR: cannot write %s - close VMware and run as Administrator." % exe)
    print("restored %s from %s" % (exe, bak))
    return 0


def main():
    ap = argparse.ArgumentParser(description="Patch vmware-vmx.exe NVMe model string")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--check", action="store_true", help="report current state (default)")
    g.add_argument("--apply", action="store_true", help="patch the binary")
    g.add_argument("--restore", action="store_true", help="restore from .bak_nvme")
    ap.add_argument("--exe", default="", help="path to vmware-vmx.exe")
    ap.add_argument("--model", default=NEW.decode(), help="replacement model string (must be 23 bytes)")
    args = ap.parse_args()

    exe = resolve_exe(args.exe)
    model = args.model.encode("ascii", "strict")

    if args.apply:
        rc = do_apply(exe, model)
    elif args.restore:
        rc = do_restore(exe)
    else:
        rc = do_check(exe, model)
    sys.exit(rc)


if __name__ == "__main__":
    main()
