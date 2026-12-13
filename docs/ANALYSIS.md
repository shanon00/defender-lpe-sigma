# Analysis by CVE

All mechanisms below are read from the published source of the upstream repositories
(see `SOURCES.md`). No exploit was executed; binary artifacts were not run.

---

## CVE-2026-50656 — RoguePlanet (2026-06-09)

**What it is.** A race condition that yields a SYSTEM shell from a standard user context on
patched Windows 10 (June 2026 cumulative) and Windows 11 (release + Canary). The author notes
the PoC itself does not work on Windows Server because a standard user cannot mount an ISO
image, but states Server builds are affected by the same bug.

**Mechanism, as reflected in the code.**

1. Loads `MpClient.dll` from the Defender installation and resolves `MpUpdateStart` — i.e. it
   drives Defender's own update/comms client rather than talking to `MsMpEng.exe` directly.
2. Reads `HKLM\SOFTWARE\Microsoft\Windows Defender` (query-only).
3. Creates working files under `%TEMP%\RP_<guid>` (payload, ISO scaffolding, pipes) and an
   alternate data stream `wermgr.exe:WDFOO`.
4. Copies the genuine signed `wermgr.exe` into the working directory and registers a task
   through the Task Scheduler COM API in the **`\Microsoft\Windows\Windows Error Reporting`**
   task folder.
5. Attaches a virtual disk (`OpenVirtualDisk` / `AttachVirtualDisk`) so the race window involves
   Defender's scan of a mounted image.
6. Wins the race; the task runs the staged `wermgr.exe` in the privileged context.

**Why it is detectable at all.** Steps 3–4 leave file and task-registration records; step 4 is
the strongest signal because the WER task folder contains exactly one legitimate task
(`QueueReporting`). Steps 1, 2, 5 leave nothing in the event log.

**Prerequisites.** Standard user (not admin), ability to mount an ISO (client SKUs), and timing.

---

## CVE-2026-69414 — ShieldBreak (bypass of CVE-2026-50656) (2026-08-11)

**What it is.** Stated by the author as a bypass of the CVE-2026-50656 fix, verified on
Windows 11 25H2 + Canary and Windows Server 2025.

**Mechanism, as reflected in the code.**

1. Creates the working directory `C:\ShieldBreak_<guid>` and WER queue entries under
   `C:\ProgramData\Microsoft\Windows\WER\ReportQueue\`.
2. Creates an object-manager directory and a symbolic link (`NtCreateDirectoryObjectEx`,
   `NtCreateSymbolicLinkObject`) whose target is
   `\??\UNC\127.0.0.1\C$\Windows\System32\phoneinfo.dll`.
3. Registers a cloud-filter sync root (`CfRegisterSyncRoot` / `CfConnectSyncRoot`) and a
   placeholder over the link target, so that Defender's "restore to original location"
   behaviour writes attacker-controlled content to `System32\phoneinfo.dll`.
4. The code explicitly checks for and complains about a pre-existing `phoneinfo.dll`
   ("Delete phoneinfo.dll fucktard") — a clean host is part of the repro.

**Detection rationale.** `phoneinfo.dll` is not shipped in `System32` on client SKUs; any write
there is high signal. The rule is writer-agnostic because the write can come from the PoC or
from Defender fetching the placeholder back.

**Prerequisites.** Ability to create a sync root (standard user), loopback admin share access
as the write path, and Defender processing the placeholder.

---

## ShieldCrash — bypass of CVE-2026-69414 (2026-09-15)

**What it is.** A second bypass in the same family, delivered through Defender's RPC surface.

**Mechanism, as reflected in the code.**

1. Builds `C:\ShieldCrash_<guid>` and loopback targets
   `\??\UNC\localhost\C$\ShieldCrash_<guid>` and `\CLFS\??\UNC\localhost\C$\ShieldCrash_<guid>`.
2. Creates object-manager directories (`NtCreateDirectoryObjectEx`) and file mappings
   (`NtCreateSection`), and copies `eicar_com.zip` (shipped in-repo) as the bait.
3. Calls `Proc42_ServerMpUpdateEngineSignature` on the WinDefend RPC endpoint with an
   attacker-chosen directory path — an update-engine path the caller is not supposed to control.

**Detection limits.** The decisive action is an RPC call, which produces no Windows event log
record. Only the staging artifacts are observable with stock telemetry. This rule is a
tripwire, not a control.

---

## RedSun (no CVE) — Defender rewrites a placeholder over a system binary

**Mechanism.** Registers a cloud-filter sync root in `%TEMP%\RS-<guid>`, creates a placeholder
for a system path (`TieringEngineService.exe` is the target the author used), and relies on
Defender's behaviour of rewriting a flagged cloud-tagged file back to its original location.
If the caller controls the sync root, the "original location" is attacker-chosen, so the write
lands as SYSTEM on a protected path.

**Detection rationale.** `MsMpEng.exe` writing a PE into `C:\Windows\System32\` is anomalous:
Defender platform and definition data live under `ProgramData`.

---

## UnDefend / BigDiskBuster (no CVE) — signature updates that never apply

**UnDefend.** Opens the `WinDefend` service, queries its configuration to derive the engine path
(`MpSvc.dll`), reads `HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates\SignatureLocation`,
and spawns threads that hold exclusive handles on engine, definition and `MRT.exe` files.

**BigDiskBuster.** Same lock approach plus volume saturation: allocates and holds disk space,
watches for file-size or update-related changes, and re-applies the block when the platform
directory changes.

**Detection rationale.** Defender stays nominally "on" while every update fails on a sharing
violation (`0x80070020` / `0x80070021`) or disk pressure. Single events are noisy on loaded
endpoints; the rule is meant to be correlated on host (≥3 events per update cycle plus an
unsigned process holding handles under `ProgramData\Microsoft\Windows Defender`).

---

## Notes on the wider drop series

The same author published lock-screen and pre-boot bypasses (`YellowKey` via NTFS transaction
logs under `System Volume Information\FsTx`; `GreatXML` via `unattend.xml` in the recovery
partition; `FastUnlock` via the Narrator lock-screen surface) and memory-corruption work
(`MiniPlasma`, a regression of CVE-2020-17103 in `cldflt`; `GreenSection` shared-section
corruption in `nvoglv64.dll`). Those are **offline or memory-only** techniques: they generate no
event-log record that Sigma can key on, which is exactly why no rules are provided for them.
Any detection for that group has to live in image/disk forensics or in EDR kernel telemetry.
