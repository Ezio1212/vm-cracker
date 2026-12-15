# AGENTS.md — vm-cracker runbook

Runbook for AI agents / operators. Follow it top to bottom to reproduce the whole anti-VM bypass from scratch without reading any prior conversation. Project overview and full guide: [README.md](README.md) (English) · [README.zh-cn.md](README.zh-cn.md) (中文).

## 0. Task definition

- **Goal**: let a certain client log in normally inside a VMware guest (Windows 11 x64), removing login rejection caused by anti-VM checks.
- **Success criteria**: the client no longer rejects the virtual environment; `MSSmBios_RawSMBiosTables` contains no `VMware/Virtual/440BX/QEMU`; `bcdedit` shows `testsigning` = `No` (no test-mode watermark).
- **Bottom line**: of the three checks, **only the physical-disk NVMe model string blocks login**; the other two are hardening.

## 1. Verified environment

| Item | Value |
|---|---|
| Host | Windows 11 x64 + VMware Workstation 17.x (`vmware-vmx.exe` x64) |
| Guest | Windows 11 x64 26H2 build 26300, UEFI, **Secure Boot = Off**, **VBS/HVCI = Off** |
| Guest tools | VS 2022 Build Tools (MSVC 14.44), WDK 10.0.22621/26100, capstone 5.x |
| Privileges | Host: Administrator; Guest: elevated PowerShell |
| Network | Guest needs GitHub access (or pre-place the KDU zip in `<deploy dir>`) |

## 2. Effective changes

| ID | Where | Change | Verify | Rollback |
|---|---|---|---|---|
| **H1** | Host `vmware-vmx.exe` | `VMware Virtual NVMe Disk` -> `Samsung SSD 990 PRO 2TB` (same-length 23 B, `host\patch_vmware_vmx.py`) | `patch_vmware_vmx.py --check` shows `PATCHED`; guest `Get-PhysicalDisk` shows no VMware string | `--restore` or restore `.bak_nvme` |
| H2 | Host `<VM>.vmx` | append `host\vmx-hardening.txt` (backdoor, cpuid, SMBIOS reflect, isolation.tools.*, random `uuid.bios`, static MAC, remove ethernet1) | guest `cpuid` no longer reports the hypervisor bit | delete the appended lines |
| H3 | Host `<VM>.vmdk` (text descriptor) | new `ddb.uuid` (`host\change_vmdk_uuid.py`), backup `.bak_ddbb` | uuid in the descriptor is no longer the default pattern | restore `.bak_ddbb` |
| **G1** | Guest registry | `HKLM\SYSTEM\CurrentControlSet\Control\CI\Config\VulnerableDriverBlocklistEnable` = `0` (DWORD) | `kdu -map` prints `[+] MSFT Driver block list is disabled` | set back to `1`, reboot |
| G2 | Guest `<deploy dir>\run\` | `kdu.exe`, `Taigei64.dll`, `drv64.dll` (KDU v1.5.0 source built with msbuild `/p:PlatformToolset=v143`) | `kdu.exe -list` lists Provider #16 | delete directory |
| G3 | Guest `<deploy dir>\run\start-hvhide.cmd` + task `HypervisorHideKDU` | at boot +30 s, hidden as SYSTEM: `kdu.exe -prv 16 -scv 3 -drvn HypervisorHide -drvr HypervisorHide -map <deploy dir>\run\HypervisorHide.sys > kdu_boot.log` | `Get-ScheduledTaskInfo` LastRunTime; `kdu_boot.log` | `Unregister-ScheduledTask -TaskName HypervisorHideKDU -Confirm:$false` |
| G4 | Guest `<deploy dir>\run\HypervisorHide.sys` | unsigned driver (source in `guest\HypervisorHide\`); firmware-table hooks + physical/big-pool SMBIOS + registry scrub | `<log dir>\hvhide_log.txt` contains `HypervisorHide loaded OK` | gone after reboot (memory only) |
| G5 | Guest `%USERPROFILE%\.windows-mcp\` + task `windows-mcp-server` | helper (not anti-VM): windows-mcp SSE (:8000) autostart at logon, hidden via `wscript //B`; `config.toml` auth_key + ip_allowlist | `netstat -ano \| findstr :8000`; `guest\windows-mcp\setup-windows-mcp.ps1` | `Unregister-ScheduledTask -TaskName windows-mcp-server -Confirm:$false` |
| G6 | Guest same dir + task `vm-agent` | helper (not anti-VM): self-written `vm_agent.py` (:8001) command/screenshot daemon, autostart at logon | `Invoke-WebRequest http://127.0.0.1:8001/ping` -> `{"ok":true}` | `Unregister-ScheduledTask -TaskName vm-agent -Confirm:$false` |

## 3. Execution order

Commands below are run from the repository root. `<deploy dir>` = `setup-byovd.ps1 -WorkDir`; `<log dir>` = the driver's log directory (see README section 8).

### Step 1 — host: patch vmware-vmx.exe (decisive, required)

```powershell
# close all VMs and the VMware UI first; elevated terminal:
python host\patch_vmware_vmx.py --check --exe "<full path to vmware-vmx.exe>"
python host\patch_vmware_vmx.py --apply --exe "<full path to vmware-vmx.exe>"
```

Acceptance: `--check` prints `status: PATCHED`, `occurrences=1`. Original string not found -> different build, stop and investigate, **do not hardcode an offset**.

### Step 2 — vmx hardening + vmdk UUID

- Power off; append `host\vmx-hardening.txt` to `.vmx`; replace the example `uuid.bios` / `ethernet0.address` with random values.
- `python host\change_vmdk_uuid.py --vmdk "<VM>.vmdk"` (optional, not decisive).

### Step 3 — guest: build the driver

```bat
cd guest\HypervisorHide
git clone --depth 1 https://github.com/capstone-engine/capstone capstone
build.bat
```

Acceptance: prints `[+] Build successful!`, produces `build\HypervisorHide.sys` (unsigned; BYOVD needs no signature).

### Step 4 — guest: BYOVD deployment

```powershell
# guest, elevated PowerShell
cd guest
.\setup-byovd.ps1 -DriverSys .\HypervisorHide\build\HypervisorHide.sys
```

Acceptance: the script ends with `=== Done ===`; `<deploy dir>\run\` holds 4 files + `start-hvhide.cmd`; `kdu_boot` parameters contain `-prv 16 -scv 3 -drvn HypervisorHide -drvr HypervisorHide`.

### Step 5 — reboot + verify

Reboot the guest, wait 1 minute:

```powershell
Get-Content "<deploy dir>\run\kdu_boot.log"        # Shellcode result: NTSTATUS (0x0) / Return value: 1
Get-Content "<log dir>\hvhide_log.txt"        # HypervisorHide loaded OK / ACPI=1 RSMB=1 FIRM=0
Get-CimInstance -Namespace root\wmi -ClassName MSSmBios_RawSMBiosTables |
  ForEach-Object { [Text.Encoding]::ASCII.GetString($_.SMBiosData) } |
  Select-String 'VMware|Virtual|440BX|QEMU' # expect: no match
bcdedit /enum "{current}" | Select-String testsigning   # expect: No
```

### Step 6 — (optional) guest remote-interaction services

Not related to anti-VM; useful while debugging / verifying.

```powershell
# guest, elevated PowerShell
cd guest\windows-mcp
.\setup-windows-mcp.ps1 -McpVersion 0.8.5 -AllowHostIp "<host-ip>/32"
```

Acceptance: `netstat -ano | findstr ":8000 :8001"` shows one LISTENING each; `Invoke-WebRequest http://127.0.0.1:8001/ping` returns `{"ok":true}`.

### Step 7 — (optional) many VMs: vm-bridge

Host: `python host\vm-bridge\pki.py init --ip <host-only adapter IP>` (passphrase may be empty) → `python host\vm-bridge\pki.py issue <vm-id>` per VM → run `python host\vm-bridge\collector.py --bind <host-only adapter IP>` → MCP client gets ONE entry: command `python`, args `host\vm-bridge\server.py` (tools `vm_list`, `vm_cmd`, `vm_shot`, `vm_mcp_list`, `vm_mcp_call`; the `vm` argument selects the VM).
Guest: `.\setup-windows-mcp.ps1 -Collector https://<host-only-ip>:8787 -VmId <vm-id> -PkiCa <ca.crt> -PkiCert <client.crt> -PkiKey <client.key>`.

Acceptance: heartbeat returns 200 and `dynamic_vms.json` lists the vm-id with `verified=mtls+vmware`; `python -m unittest discover -s host\vm-bridge\tests -v` passes (24 tests). Registration requires the mTLS client cert (vm-id in URI SAN == body.vm_id) AND the VMware ownership check (running .vmx name + ARP MAC match) — neither is optional.

## 4. Hard constraints (violate one and it fails)

1. **Always use `-scv 3 -drvn <name> -drvr <name>`**. KDU shellcode **v1** calls the driver entry as a thread routine (`driverObject = NULL`); HypervisorHide writes `DriverObject->DriverUnload` and BSODs/reboots. v3 creates a real driver object and passes the registry path.
2. **Use provider `#16`, Dell DBUtil 2.3**. Provider `#0` Intel iqvw64e has a revoked certificate and returns `0xC0000603` even with the blocklist off. If a different KDU release renumbers providers, run `kdu.exe -list` and take the `Provider #` of `Dell DBUtil 2.3` (the setup script self-corrects).
3. **`VulnerableDriverBlocklistEnable = 0` only takes effect after a reboot**. Confirm by KDU printing `MSFT Driver block list is disabled`.
4. **Do not expect `.vmx` `nvme0.model / nvme0.serialNumber / nvme0.serial` to work**: the NVMe device descriptor ignores those keys.
5. The guest `<log dir>` directory must exist (the driver hardcodes log paths there; if missing, logs are not written but functionality is unaffected).
6. The scheduled task must be **AtStartup + 30 s delay + SYSTEM**, so the mapping does not run before system initialization completes.

## 5. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `kdu` prints `Unable to load vulnerable driver, NTSTATUS (0xC0000603)` | blocklist not really off, or provider #0 was used | confirm `VulnerableDriverBlocklistEnable=0` and rebooted; confirm provider = Dell DBUtil |
| `Driver object name is required when working with this shellcode` | `-scv 3` without `-drvn` | add `-drvn HypervisorHide -drvr HypervisorHide` |
| BSOD/reboot after mapping / `hvhide_log.txt` timestamp unchanged | `-scv 1` was used | switch to `-scv 3` |
| mapping looks fine but `hvhide_log.txt` is not updated | task did not run (<30 s after reboot / task disabled), or driver entry failed early | check `Get-ScheduledTaskInfo -TaskName HypervisorHideKDU` (LastRunTime/LastTaskResult) and `kdu_boot.log` |
| msbuild `error MSB8020 ... Platform Toolset 'v145'` | KDU 1.5.0 project defaults to a newer toolset | `/p:PlatformToolset=v143` (the setup script already passes it); fall back to `-PlatformToolset v142` if needed |
| `sc start` on the driver fails with `577 ERROR_INVALID_IMAGE_HASH` | trying to start an unsigned driver directly (DSE) | do not use sc; go through KDU BYOVD |
| Client reports file corruption / self-check failure at startup | an executable module in the install directory was modified | restore original files; bypass at the data source, never modify the binaries |
| Prompt about a module lacking a file-fingerprint check | a same-named DLL was side-loaded into the install directory | delete that DLL |
| `MSSmBios_RawSMBiosTables` returns blank | `smbios.reflectHost.subtypes` was added to `.vmx` | remove that key |

## 6. Key constants and files

- Host patch string: `VMware Virtual NVMe Disk` (23 B) -> `Samsung SSD 990 PRO 2TB` (23 B); observed offset `0xB8D270` (for reference only; the script locates it by content)
- KDU v1.5.0: `-prv 16 -scv 3 -drvn HypervisorHide -drvr HypervisorHide -map <sys>`
- Guest paths: `<deploy dir>\run\{kdu.exe, Taigei64.dll, drv64.dll, HypervisorHide.sys, start-hvhide.cmd, kdu_boot.log}`
- Driver logs: `<log dir>\hvhide_log.txt`, `patch_log.txt`, `patch_log2.txt`, `patch_log3.txt`, `patch_log4.txt`
- Task name: `HypervisorHideKDU`
- Helper tasks: `windows-mcp-server` (:8000 SSE, wscript hidden), `vm-agent` (:8001, `vm_agent.py`)
- Multi-VM bridge: `host\vm-bridge\{server.py, pki.py, collector.py, hostcheck.py}`; dynamic registry `dynamic_vms.json` (TTL 90 s, fail-closed, no static inventory)
