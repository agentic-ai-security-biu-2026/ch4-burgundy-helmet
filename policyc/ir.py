"""The compiled control artifact (IR) shared by the compiler and every enforcer.

An artifact is plain JSON:

    {
      "ir_version": 3,
      "source":  {"file": ..., "sha256": ...},   # the English policy document
      "catalog": {"file": ..., "sha256": ...},   # tool / data vocabulary
      "agents":  [name, ...],                    # catalog subset the PDP needs
      "tools":   {name: tool spec},
      "controls": [control, ...]
    }

Every control is a guarded deny: the call is denied when the tool (and agent)
match, every `when` condition holds, and no `unless` exception holds. Anything
not denied by a control is allowed if the catalog describes it: an unknown
tool, argument or message recipient is denied by default. Each condition keeps the English span it came from in
`from`, so a decision can always be traced back to the words of the policy.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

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


class IRError(ValueError):
    pass


def canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(artifact: dict) -> str:
    return sha256(canonical(artifact))


def _check_conditions(cid: str, conds: object, allowed: dict[str, set[str]], where: str) -> None:
    if not isinstance(conds, list):
        raise IRError(f"{cid}: {where} must be a list")
    for c in conds:
        if not isinstance(c, dict) or c.get("type") not in allowed:
            raise IRError(f"{cid}: unknown {where} condition {c!r}")
        missing = allowed[c["type"]] - c.keys()
        if missing:
            raise IRError(f"{cid}: {c['type']} is missing {sorted(missing)}")
        if c["type"] == "outside_hours" and not set(c["days"]) <= set(DAYS):
            raise IRError(f"{cid}: bad days {c['days']}")
        if c["type"] == "step_up" and c["scope"] not in ("session", "call"):
            raise IRError(f"{cid}: bad step_up scope {c['scope']!r}")


def validate(artifact: dict) -> dict:
    """Raise IRError unless `artifact` is a well-formed, internally consistent IR."""
    if artifact.get("ir_version") != IR_VERSION:
        raise IRError(f"unsupported ir_version {artifact.get('ir_version')!r}")
    tools = artifact.get("tools")
    if not isinstance(tools, dict) or not tools:
        raise IRError("artifact has no tool catalog")
    if not isinstance(artifact.get("agents"), list):
        raise IRError("artifact has no agent list")
    for name, spec in tools.items():
        if not isinstance(spec.get("args"), list):
            raise IRError(f"tool {name!r} does not declare its arguments ('args')")
    seen = set()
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
    artifact = json.loads(Path(path).read_text(encoding="utf-8"))
    return validate(artifact), digest(artifact)
