"""The compiled control artifact (IR) shared by the compiler and every enforcer.

An artifact is plain JSON:

    {
      "ir_version": 3,
      "source":  {"file": ..., "sha256": ..., "lines_skipped": [...]},  # the English policy document
      "catalog": {"file": ..., "sha256": ...},   # tool / data vocabulary
      "agents":  [name, ...],                    # catalog subset the PDP needs
      "tools":   {name: tool spec},
      "controls": [control, ...]
    }

Every control is a guarded deny: the call is denied when the tool (and agent)
match, every `when` condition holds, and no `unless` exception holds. Anything
not denied by a control is allowed if the catalog describes it: an unknown
agent, tool, argument or message recipient is denied by default. Each condition
keeps the English span it came from in `from`, so a decision can always be
traced back to the words of the policy.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from zoneinfo import ZoneInfo

IR_VERSION = 3

# condition type -> required keys (besides "type" and "from")
WHEN = {
    "outside_hours": {"days", "start", "end", "tz"},
    "reads_any_field": {"label", "fields", "hosts"},  # hosts: servers of the same records (whole-record reads)
    "agent_has_seen": {"label"},                       # read or received, in any session since its memory was wiped
    "sink_in": {"sinks"},
    "content_matches": {"detector"},
    "outside_closed_lists": {"fields"},                # fields: {name: [allowed values]}; anything else holds
    "host_not_in": {"hosts"},
}
UNLESS = {
    "step_up": {"role", "max_age_s", "scope"},  # scope: "session" (any call) or "call" (this exact call, once)
    "session_flag": {"flag"},
    "human_approval": set(),
}
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")  # datetime.weekday() order
_HHMM = re.compile(r"(?:[01]\d|2[0-3]):[0-5]\d|24:00")


class IRError(ValueError):
    pass


def _text(v: object) -> bool:
    return isinstance(v, str)


def _names(v: object) -> bool:
    return isinstance(v, list) and all(map(_text, v))


# key of a catalog tool -> whether it holds what the enforcers expect
TOOL = {
    "kind": lambda v: v in ("read", "write", "message", "log", "network", "exec"),
    "resource": _text,
    "args": _names,
    "fields": lambda v: isinstance(v, dict) and all(map(_names, v.values())),  # field -> data labels
    "served_by": _names,
    "fields_arg": _text, "recipient_arg": _text, "content_arg": _text, "host_arg": _text, "code_arg": _text,
    "host_arg_is_url": lambda v: isinstance(v, bool),
    "via": lambda v: v == "egress-proxy",
}


def canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def text(artifact: dict) -> str:
    """What `controls.json` holds."""
    return json.dumps(artifact, indent=2, ensure_ascii=False) + "\n"


def digest(artifact: dict) -> str:
    """The digest that reports and log entries quote: what `sha256sum controls.json` prints."""
    return sha256(text(artifact).encode())


def _check_conditions(cid: str, conds: object, allowed: dict[str, set[str]], where: str) -> None:
    if not isinstance(conds, list):
        raise IRError(f"{cid}: {where} must be a list")
    for c in conds:
        if not isinstance(c, dict) or c.get("type") not in allowed:
            raise IRError(f"{cid}: unknown {where} condition {c!r}")
        missing = allowed[c["type"]] - c.keys()
        if missing:
            raise IRError(f"{cid}: {c['type']} is missing {sorted(missing)}")
        if c["type"] == "outside_hours":  # "9:00" would sort after "22:30", and the evening count as business hours
            ZoneInfo(c["tz"])
            if not (c["days"] and set(c["days"]) <= set(DAYS) and _HHMM.fullmatch(c["start"])
                    and _HHMM.fullmatch(c["end"]) and c["start"] < c["end"]):
                raise IRError(f"{cid}: bad business hours {c['days']} {c['start']}-{c['end']}")
        if c["type"] == "outside_closed_lists" and not all(map(_names, c["fields"].values())):
            raise IRError(f"{cid}: a closed list must be a list of texts")
        if c["type"] == "step_up" and c["scope"] not in ("session", "call"):
            raise IRError(f"{cid}: bad step_up scope {c['scope']!r}")


def check_catalog(catalog: dict) -> None:
    """Raise IRError unless the agents and tools of a catalog (or an artifact) are well-formed. A misspelt key or
    a text in place of a list would otherwise take a tool out of a control without a word."""
    tools = catalog.get("tools")
    if not _names(catalog.get("agents")) or not isinstance(tools, dict) or not tools:
        raise IRError("the catalog needs a list of agents and a description of every tool")
    for name, spec in tools.items():
        for key in sorted({"kind", "args", *spec}):
            if key not in TOOL or not TOOL[key](spec.get(key)):
                raise IRError(f"tool {name!r}: {key!r} is missing, misspelt or malformed ({spec.get(key)!r})")
        if unknown := sorted({v for k, v in spec.items() if k.endswith("_arg")} - set(spec["args"])):
            raise IRError(f"tool {name!r} does not declare its argument(s) {unknown}")


def validate(artifact: dict) -> dict:
    """Raise IRError unless `artifact` is a well-formed, internally consistent IR."""
    if artifact.get("ir_version") != IR_VERSION:
        raise IRError(f"unsupported ir_version {artifact.get('ir_version')!r}")
    check_catalog(artifact)
    tools, seen = artifact["tools"], set()
    for ctl in artifact.get("controls", []):
        cid = ctl.get("id")
        if not cid or cid in seen:
            raise IRError(f"missing or duplicate control id {cid!r}")
        seen.add(cid)
        if ctl.get("effect") != "deny":
            raise IRError(f"{cid}: effect must be 'deny'")
        match_tools = ctl.get("match", {}).get("tools")
        if not match_tools or any(t not in tools for t in match_tools):
            raise IRError(f"{cid}: match.tools must name catalog tools, got {match_tools!r}")
        _check_conditions(cid, ctl.get("when"), WHEN, "when")
        _check_conditions(cid, ctl.get("unless"), UNLESS, "unless")
    if not seen:
        raise IRError("artifact has no controls")
    return artifact


def load(path: str | Path) -> tuple[dict, str]:
    """Load and validate an artifact; return it with its content digest."""
    raw = Path(path).read_bytes()
    return validate(json.loads(raw)), sha256(raw)
