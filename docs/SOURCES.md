# Sources

Retrieval: 2026-12-13 (UTC+8). All content pulled read-only over the Gitea REST API /
`git clone --depth 1`; no exploit binary was executed.

## Upstream repositories

| PoC | URL | Commit | Authored | CVE (per upstream) |
|---|---|---|---|---|
| RoguePlanet | `https://git.projectnightcrawler.dev/NightmareEclipse/RoguePlanet` | `5cdf9ac45bda` | 2026-06-09 | CVE-2026-50656 (named in ShieldBreak's README) |
| RedSun | `.../NightmareEclipse/RedSun` | `98a4661e1661` | 2026-06-10 | none |
| UnDefend | `.../NightmareEclipse/UnDefend` | `3077eef9de61` | 2026-06-10 | none |
| ShieldBreak | `.../NightmareEclipse/ShieldBreak` | `be016d8c18c8` | 2026-08-11 | **CVE-2026-69414** (assigned to ShieldBreak; confirms the CVE in ShieldCrash's README) |
| ShieldCrash | `.../NightmareEclipse/ShieldCrash` | `526af1fc64ca` | 2026-09-15 | none — a further bypass of CVE-2026-69414 |
| BigDiskBuster | `.../NightmareEclipse/BigDiskBuster` | `8d3b0213bcd4` | 2026-09-19 | none |

CVE numbering note: RoguePlanet's own README does not state a CVE. The identifier
CVE-2026-50656 is applied to the RoguePlanet vulnerability in ShieldBreak's README, and
CVE-2026-69414 is applied to ShieldBreak in ShieldCrash's README (with an MSRC advisory
link). Neither was independently confirmed against MSRC/NVD while building this repository.

## Binaries present upstream (not redistributed here)

| File | sha256 |
|---|---|
| `RoguePlanet/RoguePlanet.exe` | `08295dfde704bccce015af683ca95312d45564f7321bd64cc63c034b64e08080` |
| `ShieldBreak/Warden.dll` | `691857f3f28049a7e33f5767d4e4eb3d739e1aa76c2a43c8cccadf871cfa7c1a` |
| `ShieldBreak/eicar_com.zip` | `87cc7ad5f7e8d70250bff5c92c8316f3a508c089eb81e9921c8941eca5a741d6` |
| `ShieldCrash/eicar_com.zip` | `9675e80f6d382c83a18f3458bf25fc9deff2c30af4c88594aeb308e0704766c2` |

## What was read, and what was not

- Read: `README.md`, `*.cpp`, `*.h`, project files, `Report.wer`, tree listings — used to derive
  path constants, task folders, RPC procedure names and file names cited by the rules.
- Not executed: every binary in the upstream repositories.
- Not included: exploit source, compiled binaries, `eicar_com.zip`, screenshots, or any upstream
  LICENSE text. Only detection logic and analysis are redistributed.

## Related upstream work not covered by rules

`YellowKey` (NTFS transaction logs, `System Volume Information\FsTx`), `GreatXML`
(`unattend.xml` in the recovery partition), `FastUnlock` (Narrator lock screen), `MiniPlasma`
(`cldflt` regression of CVE-2020-17103), `GreenPlasma` (CTFMON section), `GreenSection`
(`nvoglv64.dll` shared section). These are offline or memory-only and produce no Windows
event-log record; see `COVERAGE.md` rows 18–19.
