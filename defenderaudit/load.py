"""Read Get-MpPreference / Get-MpComputerStatus exports made with ConvertTo-Json.

PowerShell exports have quirks that this module smooths over:
* files are often UTF-16 with a BOM (Windows PowerShell 5.1 `Out-File` default);
* dates look like "/Date(1734567890000)/";
* a one-item list is written as a bare string, an empty one as null;
* to a non-admin, exclusion lists read "N/A: Must be an administrator to view exclusions".
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

_DATE_RE = re.compile(r"^/Date\((-?\d+)\)/$")
HIDDEN = "hidden"  # exclusions not readable by the account that exported them


@dataclass
class Host:
    name: str
    preference: dict
    status: dict
    source: str = ""
    notes: list[str] = field(default_factory=list)


def read_text(path: Path) -> str:
    raw = path.read_bytes()
    for bom, enc in ((b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be"), (b"\xef\xbb\xbf", "utf-8")):
        if raw.startswith(bom):
            return raw[len(bom):].decode(enc)
    if len(raw) > 1 and raw[1:2] == b"\x00":
        return raw.decode("utf-16-le")
    return raw.decode("utf-8")


def parse_date(value) -> datetime | None:
    if isinstance(value, str):
        m = _DATE_RE.match(value)
        if m:
            return datetime.fromtimestamp(int(m.group(1)) / 1000, tz=timezone.utc)
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    if isinstance(value, dict) and "DateTime" in value:  # ConvertTo-Json -Depth >1 shape
        return parse_date(value.get("value"))
    return None


def as_list(value) -> list | str:
    """Normalise a PowerShell array field. Returns HIDDEN when the export could not read it."""
    if value is None:
        return []
    if isinstance(value, str):
        if value.strip().lower().startswith("n/a"):
            return HIDDEN
        return [value]
    if isinstance(value, list):
        if any(isinstance(v, str) and v.strip().lower().startswith("n/a") for v in value):
            return HIDDEN
        return [v for v in value if v not in (None, "")]
    return [value]


def _host_from_obj(obj: dict, fallback: str, source: str) -> Host:
    if "preference" in obj or "status" in obj:
        pref, status = obj.get("preference") or {}, obj.get("status") or {}
        name = obj.get("hostname") or status.get("ComputerName") or fallback
    else:  # a bare Get-MpPreference or Get-MpComputerStatus object
        is_status = "AMServiceEnabled" in obj or "AntivirusSignatureAge" in obj
        pref, status = ({}, obj) if is_status else (obj, {})
        name = fallback
    if not isinstance(pref, dict) or not isinstance(status, dict):
        raise ValueError(f"{source}: preference and status must be JSON objects")
    h = Host(str(name), pref, status, source)
    if not pref:
        h.notes.append("no Get-MpPreference data")
    if not status:
        h.notes.append("no Get-MpComputerStatus data")
    return h


def load_hosts(path: str | Path) -> list[Host]:
    """Load one export file, a JSON Lines file, or a folder of them.

    In a folder, `<host>.pref.json` and `<host>.status.json` are merged into one host.
    """
    p = Path(path)
    files = sorted(x for x in p.rglob("*") if x.is_file() and x.suffix.lower() in (".json", ".jsonl")) if p.is_dir() else [p]
    if not files:
        raise ValueError(f"no .json or .jsonl exports under {p}")
    hosts: dict[str, Host] = {}
    for f in files:
        text = read_text(f).strip()
        if not text:
            continue
        stem = f.name.split(".")[0]
        objs = []
        if f.suffix.lower() == ".jsonl":
            for n, line in enumerate(text.splitlines(), 1):
                if line.strip():
                    try:
                        objs.append((json.loads(line), f"{f.name}:{n}"))
                    except json.JSONDecodeError as e:
                        raise ValueError(f"{f.name} line {n}: not valid JSON ({e.msg})") from None
        else:
            try:
                data = json.loads(text)
            except json.JSONDecodeError as e:
                raise ValueError(f"{f.name}: not valid JSON ({e.msg})") from None
            objs = [(o, f.name) for o in (data if isinstance(data, list) else [data])]
        for obj, src in objs:
            if not isinstance(obj, dict):
                raise ValueError(f"{src}: expected a JSON object")
            h = _host_from_obj(obj, stem, src)
            key = h.name.lower()
            if key in hosts:  # merge split pref/status files for the same host
                old = hosts[key]
                old.preference = old.preference or h.preference
                old.status = old.status or h.status
                old.source += f", {src}"
                old.notes = [n for n in old.notes if not ((old.preference and "MpPreference" in n) or (old.status and "MpComputerStatus" in n))]
            else:
                hosts[key] = h
    return sorted(hosts.values(), key=lambda h: h.name.lower())
