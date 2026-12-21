"""Fleet roll-up and Markdown / JSON / CSV output."""
from __future__ import annotations

import csv
import io
import json
from collections import Counter
from dataclasses import asdict, dataclass

from .checks import Finding, score
from .load import Host

ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass
class HostResult:
    host: Host
    findings: list[Finding]

    @property
    def score(self) -> tuple[int, str]:
        return score(self.findings)

    def count(self, sev: str) -> int:
        return sum(1 for f in self.findings if f.severity == sev)


def fleet_summary(results: list[HostResult]) -> dict:
    n = len(results)
    by_check: Counter[tuple[str, str]] = Counter()
    for r in results:
        for key in {(f.id, f.severity) for f in r.findings if f.severity != "info"}:
            by_check[key] += 1
    generic = {"DEF016": "Standard ASR rule not blocking", "DEF018": "Broad path exclusion",
               "DEF019": "Risky extension exclusion", "DEF020": "Risky process exclusion", "DEF022": "Signatures out of date",
               "DEF023": "No recent quick scan", "DEF024": "Remediation waiting"}
    titles: dict[tuple[str, str], str] = {}
    for r in results:
        for f in r.findings:
            titles.setdefault((f.id, f.severity), generic.get(f.id, f.title))
    excl: Counter[str] = Counter()
    for r in results:
        for f in r.findings:
            if f.id in ("DEF018", "DEF019", "DEF020"):
                excl[f.title.split(": ", 1)[1]] += 1
    scores = [r.score[0] for r in results]
    return {
        "hosts": n,
        "mean_score": round(sum(scores) / n, 1) if n else 0,
        "hosts_with_high": sum(1 for r in results if r.count("high")),
        "grades": dict(sorted(Counter(r.score[1] for r in results).items())),
        "checks": [
            {"id": cid, "severity": sev, "title": titles[(cid, sev)], "hosts": c, "share": round(c / n, 3)}
            for (cid, sev), c in sorted(by_check.items(), key=lambda kv: (ORDER[kv[0][1]], -kv[1], kv[0][0]))
        ],
        "exclusions": [{"value": v, "hosts": c} for v, c in excl.most_common()],
    }


def to_json(results: list[HostResult]) -> str:
    return json.dumps({
        "summary": fleet_summary(results),
        "hosts": [{
            "host": r.host.name, "score": r.score[0], "grade": r.score[1], "source": r.host.source,
            "notes": r.host.notes, "findings": [asdict(f) for f in sorted(r.findings, key=lambda f: (ORDER[f.severity], f.id))],
        } for r in results],
    }, indent=2)


def to_csv(results: list[HostResult]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["host", "score", "grade", "id", "severity", "title", "fix"])
    for r in results:
        for f in sorted(r.findings, key=lambda f: (ORDER[f.severity], f.id)):
            w.writerow([r.host.name, r.score[0], r.score[1], f.id, f.severity, f.title, f.fix])
    return buf.getvalue()


def to_markdown(results: list[HostResult]) -> str:
    s = fleet_summary(results)
    out = ["# Microsoft Defender audit", "",
           f"{s['hosts']} hosts, mean score {s['mean_score']}/100, {s['hosts_with_high']} with at least one high finding. "
           f"Grades: " + ", ".join(f"{g} {c}" for g, c in s["grades"].items()) + ".", ""]
    if s["checks"]:
        out += ["## Across the fleet", "", "| Check | Severity | Hosts | Share |", "|---|---|---|---|"]
        out += [f"| {c['id']} {c['title']} | {c['severity']} | {c['hosts']} | {c['share']:.0%} |" for c in s["checks"]]
        out.append("")
    if s["exclusions"]:
        out += ["Risky exclusions seen: " + ", ".join(f"`{e['value']}` ({e['hosts']})" for e in s["exclusions"]) + ".", ""]
    out += ["## Hosts (worst first)", ""]
    for r in sorted(results, key=lambda r: (r.score[0], r.host.name)):
        sc, g = r.score
        out.append(f"### {r.host.name}: {sc}/100 ({g})")
        if r.host.notes:
            out.append("_" + "; ".join(r.host.notes) + "_")
        out.append("")
        shown = [f for f in sorted(r.findings, key=lambda f: (ORDER[f.severity], f.id)) if f.severity != "info"]
        infos = [f for f in r.findings if f.severity == "info"]
        if not shown:
            out.append("No issues found.")
        for f in shown:
            out.append(f"- **{f.severity.upper()} {f.id}** {f.title}. {f.detail} Fix: {f.fix}")
        for f in infos:
            out.append(f"- note {f.id}: {f.title}. {f.detail}")
        out.append("")
    return "\n".join(out)
