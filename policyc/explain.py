"""Back-translate compiled controls into plain English (`policyc explain`).

The compiler goes English -> IR; this goes IR -> English using only the IR, so a
reviewer can put the two side by side and check that the control says what the
policy says. Nothing here is used for enforcement.
"""
from __future__ import annotations

from . import ir
from .detectors import describe

_DAY = {"mon": "Mon", "tue": "Tue", "wed": "Wed", "thu": "Thu", "fri": "Fri", "sat": "Sat", "sun": "Sun"}


def _tools(names: list[str]) -> str:
    quoted = [f"`{n}`" for n in names]
    return quoted[0] if len(quoted) == 1 else ", ".join(quoted[:-1]) + " or " + quoted[-1]


def _duration(seconds: int) -> str:
    for unit, size in (("hour", 3600), ("minute", 60)):
        if seconds % size == 0:
            n = seconds // size
            return f"{n} {unit}{'s' if n != 1 else ''}"
    return f"{seconds} seconds"


def _days(days: list[str]) -> str:
    idx = [ir.DAYS.index(d) for d in days]
    # contiguous (possibly wrapping past Sunday) ranges read as "Sun-Thu"
    for start in range(len(idx)):
        rotated = idx[start:] + idx[:start]
        if all((rotated[i] + 1) % 7 == rotated[i + 1] for i in range(len(rotated) - 1)):
            return f"{_DAY[ir.DAYS[rotated[0]]]}-{_DAY[ir.DAYS[rotated[-1]]]}"
    return ", ".join(_DAY[d] for d in days)


def _sink(sink: str) -> str:
    return f"the `{sink.split(':', 1)[1]}` agent" if sink.startswith("agent:") else "a log"


def when_text(c: dict) -> str:
    kind = c["type"]
    if kind == "outside_hours":
        return f"the time in {c['tz']} is outside {_days(c['days'])} {c['start']}-{c['end']}"
    if kind == "reads_any_field":
        text = (f"the call reads `{c['label']}` data (it asks for any of the fields {', '.join(c['fields'])}, "
                "where a missing or unknown field list counts as all of them")
        if c["hosts"]:
            text += f", or it connects to {' or '.join(c['hosts'])}, which serves the same records"
        return text + ")"
    if kind == "session_has_read":
        return f"this session has already read `{c['label']}` data (the gateway records every allowed read)"
    if kind == "sink_in":
        sinks = " or ".join(_sink(s) for s in c["sinks"])
        return f"the content goes to {sinks} (an unreadable recipient counts as all)"
    if kind == "content_matches":
        what = describe(c["detector"])
        return f"the arguments contain {'an' if what[0].lower() in 'aeiou' else 'a'} {what}"
    if kind == "host_not_in":
        return f"the destination host is not {' or '.join(c['hosts'])}"
    return f"{kind} {c}"


def unless_text(c: dict) -> str:
    kind = c["type"]
    if kind == "step_up":
        who = f"a `{c['role']}`" if c["role"] else "someone"
        if c["scope"] == "call":
            return (f"{who} completed step-up authentication for this exact call (same tool and arguments) "
                    f"within the last {_duration(c['max_age_s'])}; each step-up allows one call")
        return f"{who} completed step-up authentication in this session within the last {_duration(c['max_age_s'])}"
    if kind == "session_flag":
        return f"staff have set an active `{c['flag']}` flag on the session (the agent cannot set flags)"
    if kind == "human_approval":
        return "a human approved this exact call (same tool and arguments); each approval allows one call"
    return f"{kind} {c}"


def sentence(c: dict) -> str:
    """One English sentence for a control, built only from the IR."""
    agents = c["match"]["agents"]
    who = "any agent" if "*" in agents else " or ".join(f"the `{a}` agent" for a in agents)
    text = f"Deny {_tools(c['match']['tools'])} for {who}"
    if c["when"]:
        text += " when " + " and ".join(when_text(x) for x in c["when"])
    if c["unless"]:
        text += ", unless " + " or ".join(unless_text(x) for x in c["unless"])
    return text + "."


def explain(artifact: dict) -> str:
    out = [f"{len(artifact['controls'])} control(s) compiled from {artifact['source']['file']} "
           f"(controls sha256 {ir.digest(artifact)[:16]}). Everything not denied below is allowed for "
           f"catalogued tools; any other tool is denied.\n"]
    for c in artifact["controls"]:
        out.append(f"{c['id']}  {c['title']}  ({c['source']['file']}:{c['source']['line']})")
        out.append(f"  policy : {c['text']}.")
        out.append(f"  control: {sentence(c)}")
        for a in c["assumptions"]:
            out.append(f"  note   : {a}")
        out.append("")
    return "\n".join(out)
