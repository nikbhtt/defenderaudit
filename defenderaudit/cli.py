"""Command line: defenderaudit EXPORTS [--md R.md] [--json R.json] [--csv R.csv]."""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from .checks import check_host
from .load import load_hosts
from .report import HostResult, to_csv, to_json, to_markdown

EXIT_ON = {"high": ("high",), "medium": ("high", "medium"), "never": ()}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="defenderaudit", description="Audit Microsoft Defender exports from your own endpoints.")
    p.add_argument("exports", help="a Get-MpPreference/Get-MpComputerStatus JSON export, a .jsonl file, or a folder of them")
    p.add_argument("--md", help="write a Markdown report")
    p.add_argument("--json", help="write a JSON report")
    p.add_argument("--csv", help="write one row per finding")
    p.add_argument("--max-signature-age", type=int, default=3, help="days before signatures count as stale (default 3)")
    p.add_argument("--fail-on", choices=sorted(EXIT_ON), default="high", help="exit 1 when any host has findings at this level")
    p.add_argument("--now", help="ISO date to measure signature age from (default: now, UTC)")
    a = p.parse_args(argv)
    try:
        now = datetime.fromisoformat(a.now).replace(tzinfo=timezone.utc) if a.now else datetime.now(timezone.utc)
        hosts = load_hosts(a.exports)
    except (ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    results = [HostResult(h, check_host(h, now, a.max_signature_age)) for h in hosts]
    md = to_markdown(results)
    for path, text in ((a.md, md), (a.json, to_json(results) if a.json else ""), (a.csv, to_csv(results) if a.csv else "")):
        if path:
            Path(path).write_text(text, encoding="utf-8")
    print(md)
    levels = EXIT_ON[a.fail_on]
    return 1 if any(f.severity in levels for r in results for f in r.findings) else 0


if __name__ == "__main__":
    sys.exit(main())
