import json
from pathlib import Path

from defenderaudit.cli import main
from defenderaudit.load import load_hosts, parse_date

EX = Path(__file__).resolve().parent.parent / "examples" / "fleet"


def test_utf16_export_from_windows_powershell(tmp_path):
    text = (EX / "FIN-LT-014.json").read_text(encoding="utf-8")
    (tmp_path / "FIN-LT-014.json").write_bytes(b"\xff\xfe" + text.encode("utf-16-le"))
    (tmp_path / "nobom.json").write_bytes(text.replace("FIN-LT-014", "FIN-LT-015").encode("utf-16-le"))
    hosts = load_hosts(tmp_path)
    assert [h.name for h in hosts] == ["FIN-LT-014", "FIN-LT-015"]
    assert hosts[0].status["IsTamperProtected"] is True


def test_loads_split_files_and_merges_them():
    hosts = {h.name: h for h in load_hosts(EX)}
    assert sorted(hosts) == ["DEV-WS-031", "FIN-LT-014", "KIOSK-07", "RDP-JUMP-02"]
    jump = hosts["RDP-JUMP-02"]
    assert jump.preference["DisableRealtimeMonitoring"] is True and jump.status["AntivirusSignatureAge"] == 12
    assert jump.notes == []


def test_parse_date_formats():
    assert parse_date("/Date(1796947200000)/").isoformat().startswith("2026-12-11")
    assert parse_date("2026-12-11T00:00:00Z").day == 11
    assert parse_date("yesterday") is None


def test_bad_json_is_reported(tmp_path, capsys):
    (tmp_path / "x.json").write_text("{nope")
    assert main([str(tmp_path)]) == 2
    assert "not valid JSON" in capsys.readouterr().err


def test_cli_fleet_reports_and_exit_code(tmp_path):
    md, js, cs = tmp_path / "r.md", tmp_path / "r.json", tmp_path / "r.csv"
    rc = main([str(EX), "--now", "2026-12-21", "--md", str(md), "--json", str(js), "--csv", str(cs)])
    assert rc == 1
    data = json.loads(js.read_text())
    grades = {h["host"]: h["grade"] for h in data["hosts"]}
    assert grades == {"DEV-WS-031": "F", "FIN-LT-014": "A", "KIOSK-07": "A", "RDP-JUMP-02": "F"}
    assert data["summary"]["hosts_with_high"] == 2
    assert "Broad path exclusion" in md.read_text()
    assert cs.read_text().splitlines()[0] == "host,score,grade,id,severity,title,fix"
    good = tmp_path / "good"
    good.mkdir()
    (good / "a.json").write_text((EX / "FIN-LT-014.json").read_text())
    assert main([str(good), "--now", "2026-12-21"]) == 0
