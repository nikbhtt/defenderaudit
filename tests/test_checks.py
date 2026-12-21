from conftest import NOW, good_pref

from defenderaudit.checks import check_host, classify_path, score
from defenderaudit.load import Host


def ids(fs):
    return sorted(f.id for f in fs if f.severity != "info")


def test_well_configured_host_is_clean(host):
    fs = check_host(host(), NOW)
    assert ids(fs) == [] and score(fs) == (100, "A")


def test_realtime_and_tamper_off_are_high(host):
    fs = check_host(host(pref={"DisableRealtimeMonitoring": True}, status={"IsTamperProtected": False}), NOW)
    assert {(f.id, f.severity) for f in fs} >= {("DEF003", "high"), ("DEF004", "high")}
    assert score(fs) == (50, "F")


def test_passive_mode_is_not_reported_as_engine_off(host):
    fs = check_host(host(status={"AMRunningMode": "Passive Mode", "AntivirusEnabled": False,
                                 "RealTimeProtectionEnabled": False}), NOW)
    assert ids(fs) == [] and any(f.id == "DEF002" for f in fs)
    fs = check_host(host(status={"AntivirusEnabled": False}), NOW)
    assert "DEF001" in ids(fs)


def test_path_exclusion_classification():
    assert classify_path("C:\\") == "a whole drive"
    assert classify_path("D:\\*") == "a whole drive"
    assert classify_path("%TEMP%") == "a user-writable folder"
    assert classify_path(r"C:\Users\asha\AppData\Local\Temp\build") == "a user-writable folder"
    assert classify_path(r"\\fs01\builds") == "a network share"
    assert classify_path(r"C:\Program Files\Contoso\db\data.mdf") is None
    assert classify_path(r"C:\Users\asha\source\repos") is None


def test_extension_and_process_exclusions(host):
    fs = check_host(host(pref={"ExclusionExtension": ".PS1", "ExclusionProcess": [r"C:\Python312\python.exe", "sqlservr.exe"],
                               "ExclusionPath": [r"C:\SQLData\*.mdf"]}), NOW)
    titles = [f.title for f in fs if f.severity == "high"]
    assert titles == ["Risky extension exclusion: .ps1", "Risky process exclusion: python.exe"]


def test_hidden_exclusions_are_reported_not_ignored(host):
    na = "N/A: Must be an administrator to view exclusions"
    fs = check_host(host(pref={"ExclusionPath": [na], "ExclusionProcess": na}), NOW)
    assert [f.id for f in fs] == ["DEF021"]


def test_asr_standard_rules_must_block(host):
    p = good_pref()
    acts = list(p["AttackSurfaceReductionRules_Actions"])
    acts[0] = 2  # LSASS rule in audit
    fs = check_host(host(pref={"AttackSurfaceReductionRules_Actions": acts}), NOW)
    asr = [f for f in fs if f.id == "DEF016"]
    assert len(asr) == 1 and "audit" in asr[0].detail and "LSASS" in asr[0].title
    fs = check_host(host(pref={"AttackSurfaceReductionRules_Ids": None, "AttackSurfaceReductionRules_Actions": None}), NOW)
    assert sum(1 for f in fs if f.id == "DEF016") == 3


def test_signature_age_from_field_or_date(host):
    assert [f.severity for f in check_host(host(status={"AntivirusSignatureAge": 5}), NOW) if f.id == "DEF022"] == ["medium"]
    assert [f.severity for f in check_host(host(status={"AntivirusSignatureAge": 9}), NOW) if f.id == "DEF022"] == ["high"]
    # no age field: computed from the /Date()/ timestamp (2026-12-11 -> 10 days)
    fs = check_host(host(status={"AntivirusSignatureAge": None, "AntivirusSignatureLastUpdated": "/Date(1796947200000)/"}), NOW)
    assert [f.title for f in fs if f.id == "DEF022"] == ["Signatures are 10 days old"]


def test_pending_remediation_bits(host):
    fs = check_host(host(status={"ComputerState": 18}), NOW)
    f = [x for x in fs if x.id == "DEF024"][0]
    assert f.severity == "high" and "reboot" in f.title and "critical failure" in f.title


def test_status_only_export_skips_preference_checks():
    fs = check_host(Host("S", {}, {"AMServiceEnabled": True, "AntivirusEnabled": True, "RealTimeProtectionEnabled": True,
                                   "IsTamperProtected": True, "AntivirusSignatureAge": 0}), NOW)
    assert fs == []
