"""Text and JSON output.

Profile values (hostnames, free text) are operator-supplied and may have been
seeded from discovered network data, so control characters are stripped before
anything reaches a terminal.
"""

from __future__ import annotations

import json
import re

from it_agent.report.build import Report
from it_agent.report.model import Finding, Severity

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def clean(text: str) -> str:
    return _CONTROL.sub("?", text)


def _finding(f: Finding) -> list[str]:
    lines = [f"- [{f.severity.value.upper()}] {clean(f.title)}"]
    if f.subjects:
        shown = ", ".join(clean(s) for s in f.subjects[:8])
        more = f" (+{len(f.subjects) - 8} more)" if len(f.subjects) > 8 else ""
        lines.append(f"    about: {shown}{more}")
    lines.append(f"    why:   {clean(f.why)}")
    lines.append(f"    do:    {clean(f.fix)}")
    return lines


def render_text(r: Report) -> str:
    c = r.counts()
    summary = ", ".join(f"{c[s.value]} {s.value}" for s in Severity if c[s.value])
    pct = round(100 * r.facts_known / r.facts_total) if r.facts_total else 0
    out = [
        f"Risk and gaps report: {clean(r.profile_name)} ({r.generated})",
        f"Profile {r.facts_known}/{r.facts_total} facts known ({pct}%). "
        f"{summary or 'No findings'}.",
        "",
        "RISKS (known problems)",
    ]
    out += [x for f in r.risks for x in _finding(f)] or ["- none found from what is known"]
    out += ["", "GAPS (asked, but not known)"]
    out += [x for f in r.gaps for x in _finding(f)] or ["- none"]
    if r.not_yet_asked:
        out += [
            "",
            f"{r.not_yet_asked} question(s) not asked yet: run `it-agent interview` to continue.",
        ]
    if pct < 50:
        out += ["", "Note: the profile is mostly empty, so the absence of risks means little."]
    return "\n".join(out)


def render_json(r: Report) -> str:
    return json.dumps(r.to_dict(), indent=2, default=str)
