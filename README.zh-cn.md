# vm-cracker

**在 VMware 虚拟机里让带反虚拟机检测的某客户端正常登录。**

简体中文 | [English](README.md)

> 仅用于安全研究与互操作学习，请只在你有权使用的软件与环境中使用。

## 改了什么，效果如何

| | 改动前 | 改动后 |
|---|---|---|
| 物理磁盘 NVMe 型号 | `VMware Virtual NVMe Disk` | `Samsung SSD 990 PRO 2TB` |
| VMware backdoor 指令 | 可被 `in eax, dx / 0x5658` 探测 | `restrict_backdoor = TRUE` |
| WMI SMBIOS 字符串 | 含 `VMware` / `440BX` / `QEMU` | 全清空 |
| 测试模式水印 | — | 无（`testsigning = No`） |

## 环境与前置条件

- 宿主：Windows 11 x64 + VMware Workstation 17.x（`vmware-vmx.exe` x64），管理员权限。
- 客机：Windows 11 x64 26H2 build 26300，UEFI，Secure Boot 关闭，VBS/HVCI 关闭；管理员 PowerShell。
- 客机构建工具：VS 2022 Build Tools（MSVC x64）、WDK 10.0.22621 或更新、capstone 5.x 源码。
- 客机网络：能访问 GitHub（或预先把 KDU 源码 zip 放到部署目录 `-WorkDir`）。
- 驱动日志目录 `<日志目录>` 需存在（见第 8 节；不存在不影响功能，只是不写日志）。

## 快速开始

以下命令在仓库根目录执行；`<部署目录>` 指 `setup-byovd.ps1 -WorkDir`，`<日志目录>` 见第 8 节。

### 1. 宿主机：替换 NVMe 型号串（决定性）

关闭所有虚拟机与 VMware 界面，以管理员身份运行：

```powershell
python host\patch_vmware_vmx.py --check
python host\patch_vmware_vmx.py --apply
```

- 脚本自动在 VMware 标准安装位置查找 `vmware-vmx.exe`；非标准安装用 `--exe "<vmware-vmx.exe 路径>"` 指定。
- 按内容查找 `VMware Virtual NVMe Disk`（23 字节），等长替换为 `Samsung SSD 990 PRO 2TB`（23 字节），不依赖硬编码偏移；找不到原串就报错退出，不会破坏二进制。
- 自动备份 `vmware-vmx.exe.bak_nvme`，`--restore` 可还原；`--check` 只读检查状态。
- VMware 升级会覆盖该文件，升级后重跑一次 `--apply`。

### 2. 宿主机：`.vmx` 加固 + vmdk UUID（辅助）

关机后把 `host\vmx-hardening.txt` 追加进 `<你的VM>.vmx`，**把里面的 `uuid.bios`、`ethernet0.address` 换成你自己的随机值**；可选改 vmdk 描述符 UUID：

```powershell
python host\change_vmdk_uuid.py --vmdk "<VM 的 .vmdk 路径>"
```

### 3. 客机：构建 HypervisorHide 驱动

在客机（或任意有 VS 2022 Build Tools + WDK 的机器）里：

```bat
cd guest\HypervisorHide
git clone --depth 1 https://github.com/capstone-engine/capstone capstone
build.bat
```

产物 `build\HypervisorHide.sys`（未签名，BYOVD 不需要签名）。`build.bat` 自动探测最新的 WDK。

### 4. 客机：BYOVD 部署（管理员 PowerShell）

```powershell
cd guest
.\setup-byovd.ps1 -DriverSys .\HypervisorHide\build\HypervisorHide.sys
```

脚本会：下载并编译 KDU v1.5.0 → 部署 `<部署目录>\run\`（`kdu.exe` + 两个 DLL + 驱动）→ 把 `VulnerableDriverBlocklistEnable` 置 0 → 写启动脚本 → 注册开机任务 `HypervisorHideKDU`（AtStartup + 30 秒，SYSTEM，隐藏）。

**重启一次**（驱动阻止列表的改动需要重启生效），30 秒后任务自动映射驱动。`kdu_boot` 参数必须含 `-prv 16 -scv 3 -drvn HypervisorHide -drvr HypervisorHide`；KDU 版本不同导致 provider 编号变化时，脚本会按 `kdu -list` 自动纠正。

## 5. 验证

```powershell
Get-Content "<部署目录>\run\kdu_boot.log"      # Shellcode result: NTSTATUS (0x0) / Return value: 1
Get-Content "<日志目录>\hvhide_log.txt"      # HypervisorHide loaded OK / ACPI=1 RSMB=1 FIRM=0
Get-CimInstance -Namespace root\wmi -ClassName MSSmBios_RawSMBiosTables |
  ForEach-Object { [Text.Encoding]::ASCII.GetString($_.SMBiosData) } |
  Select-String 'VMware|Virtual|440BX|QEMU' # 期望：无匹配
bcdedit /enum "{current}" | Select-String testsigning   # 期望：No
```

宿主机侧：客机 `Get-PhysicalDisk` 的型号不再是 VMware，客户端不再因虚拟环境拒绝登录，进入正常凭据校验。

## 6. 客机交互辅助服务（可选）

与反检测主线无关，调试/验收时给宿主当"手和眼"：隐藏自启的 windows-mcp（SSE :8000，第三方 pip 包，auth_key + IP 白名单）和自写的 vm-agent（:8001，`/cmd` 执行 PowerShell、`/shot` 抓屏，无鉴权，仅限 host-only 网络）。

| 服务 | 端口 | 来源 | 鉴权 |
|---|---|---|---|
| windows-mcp (SSE MCP) | 8000 | 第三方 `windows-mcp`（pip 包，实测 0.8.5） | `config.toml` 的 `auth_key` + `ip_allowlist` |
| vm-agent | 8001 | `guest\windows-mcp\vm_agent.py` | **无鉴权**，仅限 host-only / 隔离网段 |

```powershell
cd guest\windows-mcp
.\setup-windows-mcp.ps1 -McpVersion 0.8.5 -AllowHostIp "<宿主IP>/32"
```

- `-AllowHostIp` 可选：把宿主 IP 加进 `config.toml` 的 `ip_allowlist`，不传只允许 `127.0.0.1`；已有 `config.toml` 不会被覆盖。
- 两个登录计划任务：`windows-mcp-server`（`wscript //B` 隐藏启动 `start-server-hidden.vbs`）和 `vm-agent`（`wscript //B` 隐藏启动 `start-agent-hidden.vbs`）。
- 验证：`netstat -ano | findstr ":8000 :8001"` 各一条 LISTENING；`Invoke-WebRequest http://127.0.0.1:8001/ping` 返回 `{"ok":true}`。
- vm-agent 无鉴权且可执行任意 PowerShell，只在隔离/host-only 网络里开。

## 7. 多虚拟机：vm-bridge（可选）

多台客机时，宿主只配一条 MCP（`host\vm-bridge\server.py`，stdio），所有工具带 `vm` 参数：`vm_list`、`vm_cmd`、`vm_shot`、`vm_mcp_list`、`vm_mcp_call`；工具数量不随虚拟机数量增长。`vm_cmd`/`vm_shot` 走各台 vm-agent（:8001），`vm_mcp_*` 转发到各台 windows-mcp（:8000）。

- MCP 客户端配置：`command=python`，`args=["host\\vm-bridge\\server.py"]`；VM 表只来自 collector 的动态注册表，没有静态清单兜底。
- 注册：自签 CA 与每 VM 的 mTLS 客户端证书（`python host\vm-bridge\pki.py init --ip <host-only 网卡 IP>` 建 CA 且服务器证书 SAN 带上该 IP，`pki.py issue <vm-id>` 签证书；口令可空、只用于加密私钥文件）；宿主运行 `python host\vm-bridge\collector.py --bind <host-only 网卡 IP>`，客机用 `setup-windows-mcp.ps1 -Collector <url> -VmId <id> -PkiCa <...> -PkiCert <...> -PkiKey <...>` 部署，vm-agent 每 30 秒发一次 mTLS 心跳。
- **入册必须同时通过两道校验**：mTLS 客户端证书（`URI SAN = urn:vm-bridge:vm:<vm-id>`，心跳体里的 `vm_id` 必须与证书一致）＋ VMware 归属校验（`vmrun list` 的运行中 `.vmx` 名称匹配 vm-id，且宿主 ARP 表里源 IP 的 MAC 属于该 `.vmx` 的网卡）。通过后写入 `dynamic_vms.json`，TTL 90 秒到期剔除；collector 不跑或没注册任何 VM 时 bridge 直接报错（fail-closed）。
- 测试：`python -m unittest discover -s host\vm-bridge\tests -v`（24 条）。

## 8. HypervisorHide 驱动说明

未签名 Windows x64 内核驱动，负责清理客机可读的固件 / SMBIOS 面上的虚拟机特征：

- hook 内核固件表 provider（`ACPI`、`RSMB`、`FIRM`），把每个返回的表缓冲区里的虚拟化特征字符串清掉。
- 清理 `ntoskrnl` 里缓存的原始 SMBIOS 表（`MSSmBios_RawSMBiosTables` 的返回内容）——物理 SMBIOS 表经 `MmMapIoSpace` 直接改，大池里的副本一起扫。
- 清理暴露 VMware / QEMU / VirtualBox 名称的注册表值与键。

日志：`<日志目录>\hvhide_log.txt`、`<日志目录>\patch_log.txt` ~ `patch_log4.txt`（日志目录由驱动固定写到系统盘的 `Malware` 目录，见 `guest/HypervisorHide/main.cpp`）。源码在 `guest/HypervisorHide/`（`build.bat` + `main.cpp`、`locate_firmware.cpp`、`cs_driver_mm.c/.h`、`HypervisorHide.vcxproj`），`capstone/` 不随仓库提供，需按第 3 步自行 clone。

驱动入口是普通 `DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING)`。KDU shellcode **v1** 会把入口当系统线程例程调用（`driverObject == NULL`），一跑就蓝屏重启——映射本驱动必须用 `-scv 3 -drvn <名字> -drvr <名字>`（创建真实驱动对象并传注册表路径）。provider 必须用 `#16` Dell DBUtil 2.3：`#0` Intel iqvw64e 证书已吊销，返回 `0xC0000603`。

## 9. 仓库结构

```
vm-cracker/
├── README.md             # 英文首屏（本页英文版）
├── README.zh-cn.md       # 中文首屏（本页）
├── AGENTS.md             # 给 AI agent / 操作者的执行手册（英文，唯一一份）
├── host/
│   ├── patch_vmware_vmx.py
│   ├── vmx-hardening.txt
│   ├── change_vmdk_uuid.py
│   └── vm-bridge/            # 多 VM 聚合 MCP + mTLS collector + 归属校验
└── guest/
    ├── setup-byovd.ps1
    ├── HypervisorHide/
    └── windows-mcp/
```

## 10. 回滚

- 宿主机：`python host\patch_vmware_vmx.py --restore --exe ...`；删掉 `.vmx` 追加的键；还原 `.vmdk` 的 `.bak_ddbb`。
- 客机：`Unregister-ScheduledTask -TaskName HypervisorHideKDU -Confirm:$false`，把 `VulnerableDriverBlocklistEnable` 设回 `1`，重启。
- 辅助服务：`Unregister-ScheduledTask -TaskName windows-mcp-server,vm-agent -Confirm:$false`。

## 11. 致谢

[VmwareHardenedLoader](https://github.com/hzqst/VmwareHardenedLoader) · [KDU](https://github.com/hfiref0x/KDU) · [capstone](https://github.com/capstone-engine/capstone) · [LOLDrivers](https://github.com/magicsword-io/LOLDrivers)
