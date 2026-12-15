# vm-cracker

**Make a certain client with anti-VM checks log in normally inside a VMware virtual machine.**

English | [简体中文](README.zh-cn.md)

> For security research and interoperability study only. Use only on software and environments you are authorized to use.

## What changed, what it gets you

| | Before | After |
|---|---|---|
| Physical disk NVMe model | `VMware Virtual NVMe Disk` | `Samsung SSD 990 PRO 2TB` |
| VMware backdoor instruction | detectable via `in eax, dx / 0x5658` | `restrict_backdoor = TRUE` |
| WMI SMBIOS strings | contain `VMware` / `440BX` / `QEMU` | all scrubbed |
| Test-mode watermark | — | none (`testsigning = No`) |

## Environment and prerequisites

- Host: Windows 11 x64 + VMware Workstation 17.x (`vmware-vmx.exe` x64), Administrator rights.
- Guest: Windows 11 x64 26H2 build 26300, UEFI, Secure Boot off, VBS/HVCI off; elevated PowerShell.
- Guest build tools: VS 2022 Build Tools (MSVC x64), WDK 10.0.22621 or newer, capstone 5.x sources.
- Guest network: GitHub access (or pre-place the KDU source zip in the deploy dir `-WorkDir`).
- The driver log directory `<log dir>` must exist (see section 8; if missing, logs are skipped but functionality is unaffected).

## Quick start

Commands below are run from the repository root; `<deploy dir>` is `setup-byovd.ps1 -WorkDir`, `<log dir>` see section 8.

### 1. Host: replace the NVMe model string (decisive)

Close all VMs and the VMware UI, run as Administrator:

```powershell
python host\patch_vmware_vmx.py --check
python host\patch_vmware_vmx.py --apply
```

- The script auto-detects `vmware-vmx.exe` in the standard VMware install locations; for non-standard installs pass `--exe "<path to vmware-vmx.exe>"`.
- Finds `VMware Virtual NVMe Disk` by content (23 bytes) and replaces it in place with `Samsung SSD 990 PRO 2TB` (23 bytes); no hard-coded offset; exits with an error if the string is missing, leaving the binary untouched.
- Automatic backup `vmware-vmx.exe.bak_nvme`, `--restore` to roll back; `--check` reports state read-only.
- A VMware upgrade overwrites the file; re-run `--apply` afterwards.

### 2. Host: `.vmx` hardening + vmdk UUID (supporting)

Power off the VM, append `host\vmx-hardening.txt` to `<your-vm>.vmx`, and **replace its `uuid.bios` and `ethernet0.address` with your own random values**; optionally randomize the vmdk descriptor UUID:

```powershell
python host\change_vmdk_uuid.py --vmdk "<path to the VM's .vmdk>"
```

### 3. Guest: build the HypervisorHide driver

Inside the guest (or any machine with VS 2022 Build Tools + WDK):

```bat
cd guest\HypervisorHide
git clone --depth 1 https://github.com/capstone-engine/capstone capstone
build.bat
```

Output: `build\HypervisorHide.sys` (unsigned; BYOVD needs no signature). `build.bat` auto-detects the newest WDK.

### 4. Guest: BYOVD deployment (elevated PowerShell)

```powershell
cd guest
.\setup-byovd.ps1 -DriverSys .\HypervisorHide\build\HypervisorHide.sys
```

The script downloads and builds KDU v1.5.0 -> deploys `<deploy dir>\run\` (`kdu.exe` + two DLLs + the driver) -> sets `VulnerableDriverBlocklistEnable` to 0 -> writes the startup script -> registers the boot task `HypervisorHideKDU` (AtStartup + 30 s, SYSTEM, hidden).

**Reboot once** (the blocklist change takes effect after a reboot); the task maps the driver 30 seconds after boot. The `kdu_boot` parameters must contain `-prv 16 -scv 3 -drvn HypervisorHide -drvr HypervisorHide`; if a different KDU release renumbers providers, the script self-corrects from `kdu -list`.

## 5. Verify

```powershell
Get-Content "<deploy dir>\run\kdu_boot.log"      # Shellcode result: NTSTATUS (0x0) / Return value: 1
Get-Content "<log dir>\hvhide_log.txt"      # HypervisorHide loaded OK / ACPI=1 RSMB=1 FIRM=0
Get-CimInstance -Namespace root\wmi -ClassName MSSmBios_RawSMBiosTables |
  ForEach-Object { [Text.Encoding]::ASCII.GetString($_.SMBiosData) } |
  Select-String 'VMware|Virtual|440BX|QEMU' # expect: no match
bcdedit /enum "{current}" | Select-String testsigning   # expect: No
```

Host side: the guest's `Get-PhysicalDisk` model no longer mentions VMware, and the client no longer rejects the virtual environment — it proceeds to normal credential validation.

## 6. Guest interaction helpers (optional)

Not related to the anti-VM path; they give the host "hands and eyes" while debugging / verifying: hidden-autostart windows-mcp (SSE :8000, third-party pip package, auth_key + IP allowlist) and the self-written vm-agent (:8001, PowerShell over `/cmd`, screen capture over `/shot`, no auth, host-only networks only).

| Service | Port | Source | Auth |
|---|---|---|---|
| windows-mcp (SSE MCP) | 8000 | third-party `windows-mcp` (pip package, tested 0.8.5) | `config.toml` auth_key + ip_allowlist |
| vm-agent | 8001 | `guest\windows-mcp\vm_agent.py` | **no auth**, host-only / isolated networks only |

```powershell
cd guest\windows-mcp
.\setup-windows-mcp.ps1 -McpVersion 0.8.5 -AllowHostIp "<host-ip>/32"
```

- `-AllowHostIp` optional: adds the host IP to the `config.toml` `ip_allowlist`; without it only `127.0.0.1` is allowed; an existing `config.toml` is not overwritten.
- Two logon scheduled tasks: `windows-mcp-server` (`wscript //B` launches `start-server-hidden.vbs` hidden) and `vm-agent` (`wscript //B` launches `start-agent-hidden.vbs` hidden).
- Verify: `netstat -ano | findstr ":8000 :8001"` shows one LISTENING each; `Invoke-WebRequest http://127.0.0.1:8001/ping` returns `{"ok":true}`.
- vm-agent has no auth and runs arbitrary PowerShell — enable it only on an isolated / host-only network.

## 7. Many VMs: vm-bridge (optional)

With several guests the host configures a single MCP entry (`host\vm-bridge\server.py`, stdio); every tool takes a `vm` argument: `vm_list`, `vm_cmd`, `vm_shot`, `vm_mcp_list`, `vm_mcp_call`. Tool count does not grow with VM count. `vm_cmd`/`vm_shot` use each VM's vm-agent (:8001); `vm_mcp_*` relays to each VM's windows-mcp (:8000).

- MCP client config: `command=python`, `args=["host\\vm-bridge\\server.py"]`; the VM table comes only from the collector's dynamic registry - there is no static inventory fallback.
- Registration: self-signed CA and per-VM mTLS client certs (`python host\vm-bridge\pki.py init --ip <host-only adapter IP>` for the CA with that IP in the server cert SAN, `pki.py issue <vm-id>` per VM; passphrases optional, only encrypt key files at rest). Run `python host\vm-bridge\collector.py --bind <host-only adapter IP>` on the host; deploy the guest with `setup-windows-mcp.ps1 -Collector <url> -VmId <id> -PkiCa <...> -PkiCert <...> -PkiKey <...>`, and vm-agent sends an mTLS heartbeat every 30 s.
- **Registration requires both checks**: mTLS client certificate (`URI SAN = urn:vm-bridge:vm:<vm-id>`, heartbeat `vm_id` must equal the cert) AND VMware ownership (`vmrun list` running `.vmx` name matches vm-id, and the source IP's MAC in the host ARP table belongs to that `.vmx`). Accepted entries land in `dynamic_vms.json` with a 90 s TTL; if the collector is not running or nothing is registered the bridge returns an error (fail-closed).
- Tests: `python -m unittest discover -s host\vm-bridge\tests -v` (24 tests).

## 8. HypervisorHide driver notes

An unsigned Windows x64 kernel driver that scrubs VM indicators from the firmware / SMBIOS surfaces a guest can read:

- Hooks the kernel firmware table providers (`ACPI`, `RSMB`, `FIRM`) and scrubs hypervisor strings from every returned table buffer.
- Scrubs the raw SMBIOS table cached in `ntoskrnl` (the content behind `MSSmBios_RawSMBiosTables`) — physical SMBIOS via `MmMapIoSpace` plus big-pool copies.
- Scrubs registry values and keys that expose VMware / QEMU / VirtualBox names.

Logs: `<log dir>\hvhide_log.txt`, `<log dir>\patch_log.txt` ~ `patch_log4.txt` (the log dir is fixed by the driver to the system drive's `Malware` directory, see `guest/HypervisorHide/main.cpp`). Source lives in `guest/HypervisorHide/` (`build.bat` + `main.cpp`, `locate_firmware.cpp`, `cs_driver_mm.c/.h`, `HypervisorHide.vcxproj`); `capstone/` is not shipped and must be cloned per step 3.

The entry point is a normal `DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING)`. KDU shellcode **v1** calls the entry as a system-thread routine (`driverObject == NULL`) and BSODs — mapping this driver requires `-scv 3 -drvn <name> -drvr <name>` (creates a real driver object and passes the registry path). The provider must be `#16` Dell DBUtil 2.3: `#0` Intel iqvw64e has a revoked certificate and returns `0xC0000603`.

## 9. Repository layout

```
vm-cracker/
├── README.md             # English first page (this page's English version)
├── README.zh-cn.md       # Chinese first page
├── AGENTS.md             # runbook for AI agents / operators (single copy, English)
├── host/
│   ├── patch_vmware_vmx.py
│   ├── vmx-hardening.txt
│   ├── change_vmdk_uuid.py
│   └── vm-bridge/            # multi-VM MCP aggregator + mTLS collector + ownership check
└── guest/
    ├── setup-byovd.ps1
    ├── HypervisorHide/
    └── windows-mcp/
```

## 10. Rollback

- Host: `python host\patch_vmware_vmx.py --restore --exe ...`; remove the appended `.vmx` keys; restore the `.vmdk` from `.bak_ddbb`.
- Guest: `Unregister-ScheduledTask -TaskName HypervisorHideKDU -Confirm:$false`, set `VulnerableDriverBlocklistEnable` back to `1`, reboot.
- Helpers: `Unregister-ScheduledTask -TaskName windows-mcp-server,vm-agent -Confirm:$false`.

## 11. Credits

[VmwareHardenedLoader](https://github.com/hzqst/VmwareHardenedLoader) · [KDU](https://github.com/hfiref0x/KDU) · [capstone](https://github.com/capstone-engine/capstone) · [LOLDrivers](https://github.com/magicsword-io/LOLDrivers)
