# Coverage matrix

Behavior → telemetry → rule → status. "Gap" means no Windows event-log record exists for that
step with stock auditing; the column `alternative` says where a signal could come from instead.

| # | Behavior (per upstream source) | Telemetry | Rule | Status |
|---|---|---|---|---|
| 1 | `wermgr.exe` executed from `%TEMP%\RP_<guid>` | Sysmon 1 / Security 4688 | `CVE-2026-50656/rogueplanet_wermgr_outside_system32` | covered |
| 2 | Task registered in `\Microsoft\Windows\Windows Error Reporting\` with a temp/UNC payload | TaskScheduler 106, Security 4698 | `CVE-2026-50656/rogueplanet_wer_task_folder` | covered |
| 3 | `%TEMP%\RP_<guid>` staging files, `wermgr.exe:WDFOO` stream | Sysmon 11 (file create), 15 (stream) | `CVE-2026-50656/rogueplanet_staging_artifacts` | covered |
| 4 | `OpenVirtualDisk` / `AttachVirtualDisk` (ISO mount) | none | — | **gap** (ETW `Microsoft-Windows-VHDMP`, not consumed by Sigma) |
| 5 | `MpClient.dll` → `MpUpdateStart` | none | — | **gap** |
| 6 | Read-only access to `HKLM\SOFTWARE\Microsoft\Windows Defender` | none (reads are not audited) | — | **gap** |
| 7 | `CfRegisterSyncRoot` / `CfConnectSyncRoot` (cloud filter) | ETW `Microsoft-Windows-CloudFiles` only | — | **gap** (ETW possible, needs custom collector) |
| 8 | Object-manager directory + symbolic link (`NtCreateDirectoryObjectEx`, `NtCreateSymbolicLinkObject`) | none | — | **gap** |
| 9 | `System32\phoneinfo.dll` written | Sysmon 11 | `CVE-2026-69414/shieldbreak_phoneinfo_dll_system32` | covered |
| 10 | `C:\ShieldBreak_<guid>` + WER ReportQueue entries | Sysmon 11 | `CVE-2026-69414/shieldbreak_staging_artifacts` | covered |
| 11 | `C:\ShieldCrash_<guid>` + `\??\UNC\localhost\C$` targets | Sysmon 11 | `CVE-2026-69414-bypass/shieldcrash_staging_artifacts` | covered (tripwire) |
| 12 | `ServerMpUpdateEngineSignature` RPC call into WinDefend | none by default (RPC ETW optional) | — | **gap** |
| 13 | `eicar_com.zip` dropped as bait | Sysmon 11 + AV/EDR detection | — | side effect only |
| 14 | `MsMpEng.exe` writes PE into `System32` | Sysmon 11 | `no-cve/redsun_msmpeng_writes_system32` | covered |
| 15 | `%TEMP%\RS-<guid>` sync-root working directory | Sysmon 11 | `no-cve/redsun_staging_temp` | covered |
| 16 | Exclusive handles on engine/signature/`MRT.exe`; disk saturation | no file-level event; surfaced as Defender 2001 | `no-cve/defender_signature_update_locked` | indirect |
| 17 | Broad process access to `MsMpEng.exe` | Sysmon 10 | `generic/msmpeng_broad_process_access` | covered (needs baseline) |
| 18 | Lock-screen / pre-boot BitLocker bypass (`YellowKey`, `GreatXML`, `FastUnlock`) | none (offline / pre-OS) | — | **gap** (disk/image forensics) |
| 19 | Kernel memory corruption (`MiniPlasma`/`GreenPlasma`/`GreenSection`) | none | — | **gap** (EDR kernel callbacks, crash dumps) |

## Sysmon configuration needed

| Event | Why |
|---|---|
| 1 ProcessCreate | rules 1, and parent-chain context for 2 |
| 10 ProcessAccess | rule 17 (`MsMpEng.exe` as target) |
| 11 FileCreate (with `SysmonDrv` archive off) | rules 3, 9, 10, 11, 14, 15 |
| 15 CreateStreamHash | rule 3 (`wermgr.exe:WDFOO`) |

`FileCreate` must not be filtered to `exe/dll` only — the staging artifacts are `.zip`, `.iso`,
`.wer` and extension-less files, and the `System32\phoneinfo.dll` hit relies on the writer being
captured even when the extension filter would normally exclude it.

## Corners where the rules will miss

- **Renamed constants.** Rules 3, 10, 11, 15 key on source-derived path prefixes (`RP_`, `RS-`,
  `ShieldBreak_`, `ShieldCrash_`). Any recompile changes them. Rules 1, 2, 9, 14, 17 are
  behavior-based and survive a rebuild.
- **Writer substitution.** Rule 9 catches the file, not the writer: the same path can be written
  by the PoC (`CopyFile`) or by `MsMpEng.exe` restoring a placeholder.
- **Server SKUs.** RoguePlanet's own repro does not run on Server, so the absence of rules 1–3
  hits on a server is not evidence of immunity — the author states the bug is present.
