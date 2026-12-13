# Windows Defender Privilege-Escalation Detections (Sigma)

Sigma rules for the Windows Defender attack chain published on **Project NightCrawler**
(`git.projectnightcrawler.dev`, author *NightmareEclipse*, 2026-06 → 2026-11), organized by CVE.

The upstream repositories ship working exploit code. **This repository ships no exploit code** —
only detection logic derived from the published source, plus a coverage analysis of what the
Windows event log can and cannot see for each technique.

## Rules by CVE

| CVE | PoC (upstream) | Mechanism | Rules |
|---|---|---|---|
| **CVE-2026-50656** | `RoguePlanet` (2026-06-09) | Race condition in Defender's handling of a mounted ISO + a task in the WER task folder → SYSTEM | 3 |
| **CVE-2026-69414** | `ShieldBreak` (2026-08-11) | Cloud-filter placeholder + object-manager symlink into `System32\phoneinfo.dll` | 2 |
| — (bypass of CVE-2026-69414) | `ShieldCrash` (2026-09-15) | Malicious update path fed to `ServerMpUpdateEngineSignature` over the WinDefend RPC interface | 1 |
| — (no CVE) | `RedSun` (2026-06-10) | Defender rewrites a cloud-tagged placeholder back over a system binary → SYSTEM | 2 |
| — (no CVE) | `UnDefend`, `BigDiskBuster` | Hold exclusive handles on engine/signature/MRT files, or exhaust disk, so signature updates never apply | 1 |
| cross-cutting | all of the above | Broad process access from a user-writable path into `MsMpEng.exe` | 1 |

```
rules/
├── CVE-2026-50656/                 rogueplanet_wermgr_outside_system32.yml
│                                   rogueplanet_wer_task_folder.yml
│                                   rogueplanet_staging_artifacts.yml
├── CVE-2026-50656-bypass/          shieldbreak_phoneinfo_dll_system32.yml
│                                   shieldbreak_staging_artifacts.yml
├── CVE-2026-69414/                 shieldcrash_staging_artifacts.yml
├── no-cve/                         redsun_msmpeng_writes_system32.yml
│                                   redsun_staging_temp.yml
│                                   defender_signature_update_locked.yml
└── generic/                        msmpeng_broad_process_access.yml
```

## Validation status

- `sigma check` (pySigma / sigma-cli 3.x): **0 rule errors, 0 condition errors**.
- The only warnings are `InvalidATTACKTagIssue`, caused by the validator being unable to download
  the MITRE ATT&CK dataset in the build environment. The tags used (`attack.t1036.005`,
  `attack.t1053.005`, `attack.t1074.001`, `attack.t1562.001`, `attack.t1564.004`,
  `attack.t1574.001`) are standard.
- **Not validated against live endpoint telemetry.** Rules are `status: experimental`; every
  path constant, task folder and error code is taken from the upstream source, but no rule has
  been tuned against a production sensor. Expect baseline work on `generic/` and `no-cve/`.

## What is *not* detectable with Sigma

The most interesting parts of this chain leave no event-log record at all:

- `CfRegisterSyncRoot` / cloud-filter placeholder creation (ETW-only, provider
  `Microsoft-Windows-CloudFiles`)
- Object-manager directory and symbolic-link creation (`NtCreateDirectoryObjectEx`,
  `NtCreateSymbolicLinkObject`)
- `ServerMpUpdateEngineSignature` RPC calls into `WinDefend`
- ISO/VHD attach (`OpenVirtualDisk` / `AttachVirtualDisk`)
- Read-only access to `HKLM\SOFTWARE\Microsoft\Windows Defender`

See [`docs/COVERAGE.md`](docs/COVERAGE.md) for the full matrix and the telemetry sources each
rule needs (Sysmon recommended: EID 1, 10, 11, 15; Task Scheduler Operational 106; Defender
Operational 2001).

## Usage

```bash
pip install sigma-cli
sigma convert -t splunk   rules/CVE-2026-50656/
sigma convert -t sentinel -p microsoft365defender  rules/
sigma check rules/
```

## License

MIT — see [`LICENSE`](LICENSE). Detection logic only; upstream exploit sources remain under
their own terms and are not redistributed here.

## References

- `docs/ANALYSIS.md` — per-CVE mechanism, prerequisites, and the telemetry each step leaves
- `docs/COVERAGE.md` — behavior → telemetry → rule → gap matrix
- `docs/SOURCES.md` — upstream repositories, commit hashes, retrieval date
