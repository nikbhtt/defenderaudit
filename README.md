# defenderaudit

Find the Microsoft Defender setting that quietly turned protection off, on every Windows endpoint you manage.

Defender is on by default, but real fleets drift. A developer adds `python.exe` to the exclusions so builds go faster, an old jump-box image still has real-time protection off from a migration, a GPO sets cloud protection to off, and nobody notices because the Windows Security icon stays green. defenderaudit reads the settings each endpoint reports about itself, checks them against a practical baseline, and gives every host a score, a list of fixes and a fleet view.

It is defensive and read-only: it audits exports from machines you administer, never connects to them, and changes nothing.

## How it works

1. On each of your own endpoints, run the read-only collector as an administrator (from Intune, Configuration Manager, a GPO startup script or by hand):

   ```powershell
   powershell -ExecutionPolicy Bypass -File collect.ps1 -OutDir \\fileserver\defender-exports
   ```

   It writes `<COMPUTERNAME>.json` with the output of `Get-MpPreference` and `Get-MpComputerStatus`.

2. Point defenderaudit at the folder:

   ```bash
   pip install -e .
   defenderaudit exports/ --md report.md --json report.json --csv findings.csv
   ```

Plain `Get-MpPreference | ConvertTo-Json` exports work too, including separate `HOST.pref.json` and `HOST.status.json` files (merged per host), JSON Lines with one host per line, UTF-16 files written by Windows PowerShell 5.1, and `/Date(...)/` timestamps.

## What it checks

| ID | Severity | Check |
|---|---|---|
| DEF001 | high | Antivirus engine off (and not in passive mode) |
| DEF002 | info | Passive mode: another antivirus should be primary |
| DEF003 | high | Real-time protection off |
| DEF004 | high | Tamper protection off |
| DEF005-008 | high / medium | Behaviour monitoring, download scanning, script scanning (AMSI) or block at first sight turned off |
| DEF009-011 | medium / low | Cloud protection off, samples never sent, default cloud block level |
| DEF012-014 | medium / low | Potentially unwanted apps, network protection and controlled folder access off or audit-only |
| DEF015-017 | low / medium / info | Attack surface reduction: Microsoft's three standard-protection rules (LSASS credential theft, vulnerable signed drivers, WMI persistence) must block; the other common rules are listed with their state |
| DEF018 | high / medium | Path exclusions covering a whole drive, a user-writable folder (Temp, AppData, Downloads, Public), a system folder or a network share |
| DEF019 | high | Extension exclusions for executable or script types (.exe, .dll, .ps1, .js, .vbs ...) |
| DEF020 | high | Process exclusions for interpreters and LOLBins (powershell.exe, python.exe, node.exe, rundll32.exe, mshta.exe ...) |
| DEF021 | info | Exclusions unreadable because the export was made without admin rights |
| DEF022 | high / medium | Signatures older than `--max-signature-age` days (default 3; high after 7) |
| DEF023 | low | No quick scan for more than 7 days |
| DEF024 | medium / high | Remediation pending (reboot, full scan, offline scan, critical failure) |

A narrow exclusion such as `C:\Users\asha\source\repos` or `C:\SQLData\*.mdf` is not flagged; Microsoft documents exclusions like these for build and database performance. The tool targets the ones that open a hole anyone can drop a file into.

**Score:** 100 minus 25 per high, 10 per medium and 3 per low finding; A is 90 or more, F is below 60. Info findings do not change the score.

**Exit codes:** 0 when no host has a finding at the `--fail-on` level (default `high`), 1 when one does, 2 for unreadable input. Use it as a scheduled compliance check.

## Example

`examples/fleet/` holds four synthetic hosts:

```
defenderaudit examples/fleet --now 2026-12-21
```

| Host | Score | What it finds |
|---|---|---|
| FIN-LT-014 | 100 (A) | Nothing: the baseline |
| KIOSK-07 | 100 (A) | Passive mode noted; exclusions could not be read because the export was not run as admin |
| DEV-WS-031 | 0 (F) | `AppData\Local\Temp`, `.ps1`, `python.exe` and `node.exe` excluded; LSASS ASR rule only in audit |
| RDP-JUMP-02 | 0 (F) | Real-time and tamper protection off, `D:\` excluded, 12-day-old signatures, cloud protection off, pending reboot, no ASR rules (split pref/status export) |

The fleet table shows how many hosts fail each check, so the fix that matters most across the estate is at the top.

## Limits

- It audits what the endpoint reports. A setting enforced by policy but not yet applied shows as the endpoint has it now, which is the point.
- Tamper protection can hide some settings or block changes; fix those from Defender for Endpoint or Intune rather than with `Set-MpPreference`.
- ASR rule GUIDs and the standard-protection set follow Microsoft's public documentation; review rules that block line-of-business apps in audit mode first.
- Third-party antivirus is not audited. Passive-mode hosts are only flagged for review.

## Tests

```bash
pip install -e ".[dev]" && pytest -q
```

15 tests cover clean and broken hosts, passive mode, path, extension and process exclusions, hidden exclusions, ASR rule states, signature age from the age field or the timestamp, pending remediation bits, status-only exports, UTF-16 exports, split files and the CLI reports and exit codes.

## License

MIT
