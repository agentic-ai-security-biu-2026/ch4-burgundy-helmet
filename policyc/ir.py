"""The compiled control artifact (IR) shared by the compiler and every enforcer.

An artifact is plain JSON:

    {
      "ir_version": 5,
      "source":  {"file": ..., "sha256": ..., "lines_skipped": [...]},  # the English policy document
      "catalog": {"file": ..., "sha256": ...},   # tool / data vocabulary
      "agents":  [name, ...],                    # catalog subset the PDP needs
      "tools":   {name: tool spec},
      "controls": [control, ...]
    }

Every control is a guarded deny: the call is denied when the tool (and agent)
match, every `when` condition holds, and no `unless` exception holds. A request
to a server that does the same as the tool matches as well: `match` may hold
`hosts`, {server: [HTTP methods that are not the same as calling the tool]}.
Anything not denied by a control is allowed if the catalog describes it: an
unknown agent, tool, argument or message recipient is denied by default. Each
condition keeps the English span it came from in `from`, so a decision can
always be traced back to the words of the policy.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from zoneinfo import ZoneInfo

IR_VERSION = 5

# condition type -> required keys (besides "type" and "from")
WHEN = {
    "outside_hours": {"days", "start", "end", "tz"},
    "reads_any_field": {"label", "fields", "hosts"},  # hosts: servers of the same records (whole-record reads)
    "agent_has_seen": {"label"},                       # read or received, in any session since its memory was wiped
    "sink_in": {"sinks"},
    "content_matches": {"detector"},
    "outside_closed_lists": {"fields"},                # fields: {name: [allowed values]}; anything else holds
    "host_not_in": {"hosts", "methods"},               # methods: the only HTTP ones allowed there; None: all are
}
UNLESS = {
    "step_up": {"role", "max_age_s", "scope"},  # scope: "session" (any call) or "call" (this exact call, once)
    "session_flag": {"flag"},
    "human_approval": set(),
}
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")  # datetime.weekday() order
_HHMM = re.compile(r"(?:[01]\d|2[0-3]):[0-5]\d|24:00")
HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*")


class IRError(ValueError):
    pass


def _text(v: object) -> bool:
    return isinstance(v, str)


def _names(v: object) -> bool:
    return isinstance(v, list) and all(map(_text, v))


# What the catalog says about a tool: every kind needs these keys, and may have those. Any other key would be ignored.
KINDS: dict[str, tuple[set[str], set[str]]] = {
    "read": (set(), {"resource", "fields", "fields_arg", "served_by"}),
    "write": (set(), {"resource", "served_by"}),
    "message": (set(), {"recipient_arg", "content_arg"}),
    "log": (set(), {"content_arg"}),
    "network": ({"host_arg"}, {"host_arg_is_url", "method_arg", "method", "via"}),
    "exec": ({"code_arg"}, set()),
}
# key -> whether it holds what the enforcers expect
TOOL = {
    "kind": lambda v: _text(v) and v in KINDS,
    "args": _names,
    "resource": _text,
    "fields": lambda v: isinstance(v, dict) and all(map(_names, v.values())),  # field -> data labels
    "served_by": lambda v: _names(v) and all(map(HOST.fullmatch, v)),  # servers that do the same over HTTP
    "fields_arg": _text, "recipient_arg": _text, "content_arg": _text, "host_arg": _text, "code_arg": _text,
    "host_arg_is_url": lambda v: isinstance(v, bool),
    "method_arg": _text, "method": _text,  # the HTTP method: the argument that holds it, or the only one there is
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
        if c["type"] == "host_not_in" and not (c["methods"] is None or _names(c["methods"])):
            raise IRError(f"{cid}: bad list of HTTP methods {c['methods']!r}")
        if c["type"] == "step_up" and c["scope"] not in ("session", "call"):
            raise IRError(f"{cid}: bad step_up scope {c['scope']!r}")


def check_catalog(catalog: dict) -> None:
    """Raise IRError unless the agents and tools of a catalog (or an artifact) are well-formed. A misspelt key, a
    key of another kind of tool, or a text in place of a list would take a tool out of a control without a word."""
    tools = catalog.get("tools")
    if not (_names(catalog.get("agents")) and isinstance(tools, dict) and tools
            and all(isinstance(spec, dict) for spec in tools.values())):
        raise IRError("the catalog needs a list of agents and a description of every tool")
    for name, spec in tools.items():
        needs, may_have = KINDS.get(str(spec.get("kind")), (set(), set(spec)))
        for key in sorted({"kind", "args"} | needs | set(spec)):
            if key not in TOOL or not TOOL[key](spec.get(key)):
                raise IRError(f"tool {name!r}: {key!r} is missing, misspelt or malformed ({spec.get(key)!r})")
        if ignored := sorted(set(spec) - {"kind", "args"} - needs - may_have):
            raise IRError(f"tool {name!r}: {ignored} would be ignored for a tool of kind {spec['kind']!r}")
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
        hosts = ctl["match"].get("hosts", {})
        if not isinstance(hosts, dict) or not all(HOST.fullmatch(h) and _names(m) for h, m in hosts.items()):
            raise IRError(f"{cid}: match.hosts must map servers to lists of methods, got {hosts!r}")
        _check_conditions(cid, ctl.get("when"), WHEN, "when")
        _check_conditions(cid, ctl.get("unless"), UNLESS, "unless")
    if not seen:
        raise IRError("artifact has no controls")
    return artifact


def load(path: str | Path) -> tuple[dict, str]:
    """Load and validate an artifact; return it with its content digest.

    An outdated artifact is refused: the policy or the catalog that it was compiled from is at hand, and has changed.
    """
    raw = Path(path).read_bytes()
    artifact = validate(json.loads(raw))
    for origin in (artifact["source"], artifact["catalog"]):
        file = Path(origin["file"])
        if file.is_file() and sha256(file.read_bytes()) != origin["sha256"]:
            raise IRError(f"{file} has changed since {path} was compiled from it; compile it again")
    return artifact, sha256(raw)
