#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
change_vmdk_uuid.py

Randomize the virtual disk UUID (ddb.uuid) in a VMDK text descriptor so the
guest no longer sees the default UUID pattern.

Notes:
    - Only works on a *text descriptor* .vmdk (the small file that starts
      with "# Disk DescriptorFile"). For monolithic SCSI/sparse VMDKs the
      descriptor is embedded in the binary file; convert to a descriptor +
      flat extent layout first.
    - The VM must be powered off.
    - A one-time backup "<vmdk>.bak_ddbb" is created next to the file.
    - VMware refreshes CID / ddb.longContentID itself on the next power-on.

Usage:
    python change_vmdk_uuid.py --vmdk "C:\\VMs\\MyVM\\MyVM.vmdk"
    python change_vmdk_uuid.py --vmdk "..." --uuid "2b 7e 41 90 1d 55 6a 2c-7f 0e 93 d4 28 61 b5 47"
"""

import argparse
import os
import re
import sys

UUID_RE = re.compile(r'(?m)^(ddb\.uuid\s*=\s*")([^"]*)(")')
BACKUP_SUFFIX = ".bak_ddbb"


def random_uuid() -> str:
    b = os.urandom(16)
    hexs = ["%02x" % x for x in b]
    return " ".join(hexs[:8]) + "-" + " ".join(hexs[8:])


def main():
    ap = argparse.ArgumentParser(description="Randomize ddb.uuid in a VMDK text descriptor")
    ap.add_argument("--vmdk", required=True, help="path to the text descriptor .vmdk")
    ap.add_argument("--uuid", default="", help="explicit UUID in VMware format (random if omitted)")
    args = ap.parse_args()

    path = args.vmdk
    if not os.path.isfile(path):
        sys.exit("ERROR: %s not found" % path)

    raw = open(path, "rb").read()
    text = raw.decode("latin-1")
    if "# Disk DescriptorFile" not in text[:128]:
        sys.exit("ERROR: %s is not a VMDK text descriptor (missing '# Disk DescriptorFile')." % path)

    m = UUID_RE.search(text)
    if not m:
        sys.exit("ERROR: ddb.uuid line not found in %s" % path)

    old_uuid = m.group(2)
    new_uuid = args.uuid.strip() or random_uuid()

    bak = path + BACKUP_SUFFIX
    if not os.path.isfile(bak):
        open(bak, "wb").write(raw)
        print("backup: %s" % bak)
    else:
        print("backup: %s (existing, kept)" % bak)

    text2, n = UUID_RE.subn(lambda mm: mm.group(1) + new_uuid + mm.group(3), text)
    if n != 1:
        sys.exit("ERROR: expected exactly 1 ddb.uuid line, replaced %d" % n)
    try:
        open(path, "wb").write(text2.encode("latin-1"))
    except PermissionError:
        sys.exit("ERROR: cannot write %s - power off the VM and run elevated." % path)

    print("ddb.uuid:")
    print("  old: %s" % old_uuid)
    print("  new: %s" % new_uuid)


if __name__ == "__main__":
    main()
