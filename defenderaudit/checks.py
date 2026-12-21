"""Defender checks. Each returns findings for one host; nothing here talks to the host."""
from __future__ import annotations

import ntpath
import re
from dataclasses import dataclass
from datetime import datetime

from .load import HIDDEN, Host, as_list, parse_date

WEIGHT = {"high": 25, "medium": 10, "low": 3, "info": 0}


@dataclass(frozen=True)
class Finding:
    id: str
    severity: str
    title: str
    detail: str
    fix: str


# Microsoft's "standard protection" ASR rules: low risk of breaking line-of-business apps.
STANDARD_ASR = {
    "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "Block credential stealing from LSASS",
    "56a863a9-875e-4185-98a7-b882c64b5ce5": "Block abuse of exploited vulnerable signed drivers",
    "e6db77e5-3df2-4cf1-b95a-636979351e5b": "Block persistence through WMI event subscription",
}
OTHER_ASR = {
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": "Block executable content from email client and webmail",
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a": "Block all Office applications from creating child processes",
    "3b576869-a4ec-4529-8536-b80a7769e899": "Block Office applications from creating executable content",
    "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84": "Block Office applications from injecting code into other processes",
    "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b": "Block Win32 API calls from Office macros",
    "d3e037e1-3eb8-44c8-a917-57927947596d": "Block JavaScript or VBScript from launching downloaded executable content",
    "5beb7efe-fd9a-4556-801d-275e5ffc04cc": "Block execution of potentially obfuscated scripts",
    "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4": "Block untrusted and unsigned processes that run from USB",
    "c1db55ab-c21a-4637-bb3f-a12568109d35": "Use advanced protection against ransomware",
    "d1e49aac-8f56-4280-b9ba-993a6d77406c": "Block process creations originating from PSExec and WMI commands",
}
ASR_ACTION = {0: "off", 1: "block", 2: "audit", 6: "warn"}

RISKY_EXTENSIONS = {"exe", "dll", "sys", "scr", "com", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse",
                    "wsf", "hta", "msi", "lnk", "jar", "py", "zip", "iso", "img"}
RISKY_PROCESSES = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                   "rundll32.exe", "regsvr32.exe", "msbuild.exe", "python.exe", "pythonw.exe", "node.exe",
                   "java.exe", "javaw.exe", "explorer.exe", "svchost.exe", "w3wp.exe", "certutil.exe", "bitsadmin.exe"}
# Folders any user (or a downloaded file) can write to: excluding them lets malware hide there.
_WRITABLE = [
    r"%temp%", r"%tmp%", r"%appdata%", r"%localappdata%", r"%userprofile%", r"%public%",
    r"c:\users\public", r"c:\windows\temp", r"c:\temp", r"c:\programdata",
    r"\appdata\local\temp", r"\appdata\roaming", r"\appdata\local", r"\downloads", r"\desktop",
]
_DRIVE_ROOT = re.compile(r"^[a-z]:\\?\*?(\\\*)?$")


def _bool(d: dict, key: str):
    v = d.get(key)
    return v if isinstance(v, bool) else None


def _int(d: dict, key: str):
    v = d.get(key)
    if isinstance(v, bool) or v is None:
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def classify_path(path: str) -> str | None:
    """Why an exclusion path is risky, or None when it is narrow enough."""
    p = path.strip().strip('"').lower().replace("/", "\\")
    if p in ("*", "\\", "\\*") or _DRIVE_ROOT.match(p):
        return "a whole drive"
    if p.startswith("\\\\"):
        return "a network share"
    if p in (r"c:\windows", r"c:\windows\*", r"c:\windows\system32", r"c:\program files", r"c:\program files (x86)", r"c:\users", r"c:\users\*"):
        return "a system-wide folder"
    for w in _WRITABLE:
        if p.startswith(w) or w in p:
            return "a user-writable folder"
    base = ntpath.basename(p.rstrip("\\"))
    if "*" in p and base in ("*", "*.*"):
        return "a wildcard over a whole folder tree"
    return None


def check_host(h: Host, now: datetime, max_sig_age: int = 3) -> list[Finding]:
    f: list[Finding] = []
    pref, st = h.preference, h.status

    def add(id_, sev, title, detail, fix):
        f.append(Finding(id_, sev, title, detail, fix))

    # --- engine state (status) ---
    mode = str(st.get("AMRunningMode") or "")
    passive = "passive" in mode.lower()
    if _bool(st, "AMServiceEnabled") is False or _bool(st, "AntivirusEnabled") is False:
        if passive:
            add("DEF002", "info", "Defender is in passive mode",
                f"AMRunningMode is '{mode}', so another antivirus is expected to be primary.",
                "Confirm the third-party antivirus is installed, current and reporting on this host.")
        else:
            add("DEF001", "high", "Antivirus engine is off", "AMServiceEnabled or AntivirusEnabled is false.",
                "Start the WinDefend service and find the policy or tool that disabled it.")
    elif passive:
        add("DEF002", "info", "Defender is in passive mode", f"AMRunningMode is '{mode}'.",
            "Confirm another antivirus is primary on this host.")

    rtp_off = _bool(pref, "DisableRealtimeMonitoring") is True or _bool(st, "RealTimeProtectionEnabled") is False
    if rtp_off and not passive:
        add("DEF003", "high", "Real-time protection is off",
            "Files are only scanned on schedule or on demand; malware can run without a check.",
            "Set-MpPreference -DisableRealtimeMonitoring $false, then remove the GPO or Intune setting that turned it off.")
    if _bool(st, "IsTamperProtected") is False:
        add("DEF004", "high", "Tamper protection is off",
            "Malware or a local admin can turn Defender settings off silently.",
            "Turn on tamper protection from Microsoft Defender for Endpoint or Intune; it cannot be set from PowerShell.")
    for key, sev, name in (("DisableBehaviorMonitoring", "high", "Behaviour monitoring"),
                           ("DisableIOAVProtection", "medium", "Scanning of downloads and attachments"),
                           ("DisableScriptScanning", "medium", "Script scanning (AMSI)"),
                           ("DisableBlockAtFirstSeen", "medium", "Block at first sight")):
        if _bool(pref, key) is True:
            add({"DisableBehaviorMonitoring": "DEF005", "DisableIOAVProtection": "DEF006",
                 "DisableScriptScanning": "DEF007", "DisableBlockAtFirstSeen": "DEF008"}[key],
                sev, f"{name} is off", f"{key} is true.", f"Set-MpPreference -{key} $false")

    # --- cloud protection ---
    maps = _int(pref, "MAPSReporting")
    if maps == 0:
        add("DEF009", "medium", "Cloud-delivered protection is off",
            "MAPSReporting is 0, so new threats are not checked against Microsoft's cloud and block at first sight cannot work.",
            "Set-MpPreference -MAPSReporting Advanced")
    if _int(pref, "SubmitSamplesConsent") == 2:
        add("DEF010", "low", "Sample submission is set to never send",
            "Unknown files are never sent for analysis, which slows protection against new malware.",
            "Set-MpPreference -SubmitSamplesConsent SendSafeSamples")
    cbl = _int(pref, "CloudBlockLevel")
    if maps not in (None, 0) and cbl == 0:
        add("DEF011", "low", "Cloud block level is default",
            "CloudBlockLevel 0 uses the default verdict threshold.",
            "Consider Set-MpPreference -CloudBlockLevel High after testing on a pilot group.")

    # --- exploit and ransomware features ---
    pua = _int(pref, "PUAProtection")
    if pua == 0:
        add("DEF012", "medium", "Potentially unwanted app blocking is off", "PUAProtection is 0.",
            "Set-MpPreference -PUAProtection Enabled")
    elif pua == 2:
        add("DEF012", "low", "Potentially unwanted apps are only audited", "PUAProtection is 2 (audit).",
            "Move to Enabled once the audit log is clean.")
    np_ = _int(pref, "EnableNetworkProtection")
    if np_ == 0:
        add("DEF013", "medium", "Network protection is off",
            "Connections to known phishing and malware hosts are not blocked outside the browser.",
            "Set-MpPreference -EnableNetworkProtection Enabled")
    elif np_ == 2:
        add("DEF013", "low", "Network protection is only audited", "EnableNetworkProtection is 2 (audit).",
            "Move to Enabled once the audit log is clean.")
    if _int(pref, "EnableControlledFolderAccess") == 0:
        add("DEF014", "low", "Controlled folder access is off",
            "Untrusted apps can modify protected folders, which is how ransomware encrypts documents.",
            "Pilot Set-MpPreference -EnableControlledFolderAccess AuditMode, then Enabled.")

    if not pref:
        return f + _status_checks(h, now, max_sig_age)

    # --- attack surface reduction rules ---
    ids = as_list(pref.get("AttackSurfaceReductionRules_Ids"))
    acts = as_list(pref.get("AttackSurfaceReductionRules_Actions"))
    rules: dict[str, str] = {}
    if isinstance(ids, list) and isinstance(acts, list):
        if len(ids) != len(acts):
            add("DEF015", "low", "ASR rule list is inconsistent",
                f"{len(ids)} rule ids but {len(acts)} actions in the export.", "Re-export with ConvertTo-Json -Depth 3.")
        for rid, act in zip(ids, acts):
            try:
                rules[str(rid).lower()] = ASR_ACTION.get(int(act), f"unknown ({act})")
            except (TypeError, ValueError):
                rules[str(rid).lower()] = f"unknown ({act})"
    for rid, name in STANDARD_ASR.items():
        state = rules.get(rid, "not configured")
        if state != "block":
            add("DEF016", "medium", f"Standard ASR rule not blocking: {name}",
                f"Rule {rid} is {state}. Microsoft recommends this rule in block mode for nearly every device.",
                f"Add-MpPreference -AttackSurfaceReductionRules_Ids {rid} -AttackSurfaceReductionRules_Actions Enabled")
    weak = [f"{name} ({rules.get(rid, 'not configured')})" for rid, name in OTHER_ASR.items() if rules.get(rid) != "block"]
    if weak:
        add("DEF017", "info", f"{len(weak)} of {len(OTHER_ASR)} other ASR rules are not blocking",
            "; ".join(weak), "Run these in audit mode for two weeks, review the events, then switch the clean ones to block.")

    # --- exclusions ---
    for key, kind in (("ExclusionPath", "path"), ("ExclusionExtension", "extension"), ("ExclusionProcess", "process")):
        vals = as_list(pref.get(key))
        if vals == HIDDEN:
            if kind == "path":
                add("DEF021", "info", "Exclusions could not be read",
                    "The export was made without admin rights, so exclusions show as N/A.",
                    "Re-run the collector as an administrator (or SYSTEM) to audit exclusions.")
            continue
        for v in vals:
            s = str(v)
            if kind == "path":
                why = classify_path(s)
                if why:
                    add("DEF018", "high" if why in ("a whole drive", "a user-writable folder") else "medium",
                        f"Broad path exclusion: {s}", f"Excludes {why}; anything placed there is never scanned.",
                        f"Remove-MpPreference -ExclusionPath '{s}', then exclude only the specific application files that need it.")
            elif kind == "extension":
                ext = s.lower().lstrip("*").lstrip(".")
                if ext in RISKY_EXTENSIONS:
                    add("DEF019", "high", f"Risky extension exclusion: .{ext}",
                        f"Every .{ext} file on the machine is skipped, wherever it is.",
                        f"Remove-MpPreference -ExclusionExtension '{s}'")
            else:
                name = ntpath.basename(s.replace("/", "\\")).lower()
                if name in RISKY_PROCESSES:
                    add("DEF020", "high", f"Risky process exclusion: {name}",
                        f"Files opened by {name} are not scanned; attackers use this process to run payloads.",
                        f"Remove-MpPreference -ExclusionProcess '{s}'")

    return f + _status_checks(h, now, max_sig_age)


def _status_checks(h: Host, now: datetime, max_sig_age: int) -> list[Finding]:
    f: list[Finding] = []
    st = h.status

    def add(id_, sev, title, detail, fix):
        f.append(Finding(id_, sev, title, detail, fix))

    # --- freshness ---
    age = _int(st, "AntivirusSignatureAge")
    last = parse_date(st.get("AntivirusSignatureLastUpdated"))
    if age is None and last is not None:
        age = (now - last).days
    if age is not None and age > max_sig_age:
        add("DEF022", "high" if age > 7 else "medium", f"Signatures are {age} days old",
            f"Security intelligence older than {max_sig_age} days misses recent malware.",
            "Update-MpSignature, then check the update source (WSUS, Configuration Manager or Microsoft Update).")
    elif _bool(st, "DefenderSignaturesOutOfDate") is True:
        add("DEF022", "medium", "Signatures are marked out of date", "DefenderSignaturesOutOfDate is true.", "Update-MpSignature")
    qs, fs = _int(st, "QuickScanAge"), _int(st, "FullScanAge")
    if qs is not None and qs > 7:
        add("DEF023", "low", f"No quick scan for {qs} days", "Scheduled scans are not running.",
            "Check ScanScheduleDay / ScanScheduleQuickScanTime and that the device is on at scan time.")
    state = _int(st, "ComputerState")
    if state:
        reasons = [n for bit, n in ((1, "full scan"), (2, "reboot"), (4, "manual steps"), (8, "offline scan"), (16, "critical failure")) if state & bit]
        add("DEF024", "high" if state & 16 else "medium", "Remediation is waiting: " + ", ".join(reasons),
            f"ComputerState is {state}; a detected threat may not be fully removed.",
            "Open Windows Security on the device, or run the pending action from Defender for Endpoint.")
    return f


def score(findings: list[Finding]) -> tuple[int, str]:
    s = max(0, 100 - sum(WEIGHT[x.severity] for x in findings))
    grade = "A" if s >= 90 else "B" if s >= 80 else "C" if s >= 70 else "D" if s >= 60 else "F"
    return s, grade
