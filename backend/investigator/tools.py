"""The investigator's tools: definitions, input validation and execution.

Design rules:
- The model never supplies a tenant. `tenant_id` comes from the run's context,
  so a tool call can only ever read the tenant the alert belongs to.
- Every input is validated in code before anything runs, even though the API is
  asked for strict schemas: the model's output is untrusted input too.
- Read-only tools run straight away. Action tools never run when the model
  calls them: the loop turns the call into an approval request (see loop.py),
  and only a human decision can lead to execution.
- `submit_verdict` ends the run.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

import jsonschema

from .datastore import DataStore

ACTIONS = ["revoke_sessions", "disable_api_key", "block_ip", "isolate_host"]
LOG_SOURCES = ["idp", "email", "proxy", "endpoint", "cloud", "code"]
VERDICT_TOOL = "submit_verdict"
MAX_RESULTS = 50

_USERNAME = {"type": "string", "minLength": 1, "maxLength": 64}
_REASON = {"type": "string", "minLength": 1, "maxLength": 600,
           "description": "Why this action is needed, citing key evidence ids. At most 600 characters. Shown to the human approver."}

# One schema per tool. The full schema (with length/number limits) is what our
# code validates against; `api_definitions()` strips the keywords the API's
# strict mode doesn't need, so there is a single source of truth.
TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "search_logs": {
        "description": (
            "Search this organisation's security logs (identity provider, email, web proxy, "
            "endpoint, cloud API and code-scanning events), oldest first. All filters are "
            "optional and combine with AND. Returns at most 50 events."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "user": {**_USERNAME, "description": "Only events for this username."},
                "source": {"type": "string", "enum": LOG_SOURCES, "description": "Only events from this log source."},
                "contains": {"type": "string", "minLength": 1, "maxLength": 200,
                             "description": "Case-insensitive text that must appear anywhere in the event (an IP, domain, key id, file name...)."},
                "since": {"type": "string", "description": "Earliest timestamp, ISO 8601 UTC, e.g. 2026-12-11T00:00:00Z."},
                "until": {"type": "string", "description": "Latest timestamp, ISO 8601 UTC."},
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_RESULTS, "description": "Max events to return (default 50)."},
            },
            "required": [],
            "additionalProperties": False,
        },
    },
    "get_user": {
        "description": (
            "Get a user's or service account's directory profile: role, department, VIP status, "
            "groups, usual sign-in countries, devices, API keys, and HR notes such as travel."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"username": _USERNAME},
            "required": ["username"],
            "additionalProperties": False,
        },
    },
    "get_login_history": {
        "description": (
            "Get a user's recent sign-in attempts (time, IP, country, success or failure, MFA "
            "result, device, user agent), most recent last."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "username": _USERNAME,
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_RESULTS,
                          "description": "How many of the most recent attempts to return (default 30)."},
            },
            "required": ["username"],
            "additionalProperties": False,
        },
    },
    "lookup_ip": {
        "description": "Look up an IP address in threat intelligence: reputation, ASN, country, tags, first seen.",
        "input_schema": {
            "type": "object",
            "properties": {"ip": {"type": "string", "minLength": 2, "maxLength": 45}},
            "required": ["ip"],
            "additionalProperties": False,
        },
    },
    "check_domain": {
        "description": (
            "Look up a domain in threat intelligence: registration date and age, category, "
            "reputation, whether it imitates another domain, and the IP it resolves to."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"domain": {"type": "string", "minLength": 3, "maxLength": 253}},
            "required": ["domain"],
            "additionalProperties": False,
        },
    },
    # ---- action tools: each call becomes a request for human approval ----
    "revoke_sessions": {
        "description": (
            "REQUIRES HUMAN APPROVAL. Request that all of a user's active sessions be revoked, "
            "signing them out everywhere. The run pauses until an approver decides."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"username": _USERNAME, "reason": _REASON},
            "required": ["username", "reason"],
            "additionalProperties": False,
        },
    },
    "disable_api_key": {
        "description": "REQUIRES HUMAN APPROVAL. Request that a cloud API key be disabled. The run pauses until an approver decides.",
        "input_schema": {
            "type": "object",
            "properties": {"api_key_id": {"type": "string", "minLength": 1, "maxLength": 64}, "reason": _REASON},
            "required": ["api_key_id", "reason"],
            "additionalProperties": False,
        },
    },
    "block_ip": {
        "description": "REQUIRES HUMAN APPROVAL. Request that an external IP address be blocked organisation-wide. The run pauses until an approver decides.",
        "input_schema": {
            "type": "object",
            "properties": {"ip": {"type": "string", "minLength": 2, "maxLength": 45}, "reason": _REASON},
            "required": ["ip", "reason"],
            "additionalProperties": False,
        },
    },
    "isolate_host": {
        "description": "REQUIRES HUMAN APPROVAL. Request that a device be isolated from the network. The run pauses until an approver decides.",
        "input_schema": {
            "type": "object",
            "properties": {"device_id": {"type": "string", "minLength": 1, "maxLength": 64}, "reason": _REASON},
            "required": ["device_id", "reason"],
            "additionalProperties": False,
        },
    },
    VERDICT_TOOL: {
        "description": (
            "Finish the investigation. Call this exactly once, as your final action, when you "
            "have enough evidence. Recommended actions are proposals for a human to review; "
            "they are not executed by this call."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "verdict": {"type": "string", "enum": ["true_positive", "false_positive", "inconclusive"]},
                "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
                "summary": {"type": "string", "minLength": 1, "maxLength": 2000,
                            "description": "Two to five sentences a SOC lead can read in 20 seconds."},
                "evidence": {"type": "array", "maxItems": 15,
                             "items": {"type": "string", "minLength": 1, "maxLength": 400},
                             "description": "The specific facts (with timestamps, IPs, event ids) behind the verdict."},
                "mitre_techniques": {"type": "array", "maxItems": 10,
                                     "items": {"type": "string", "maxLength": 20},
                                     "description": "MITRE ATT&CK technique ids, e.g. T1621. Empty if none apply."},
                "recommended_actions": {
                    "type": "array", "maxItems": 8,
                    "items": {
                        "type": "object",
                        "properties": {
                            "action": {"type": "string", "enum": ACTIONS},
                            "target": {"type": "string", "minLength": 1, "maxLength": 253,
                                       "description": "Username, API key id, IP address or device id."},
                            "reason": {"type": "string", "minLength": 1, "maxLength": 400},
                        },
                        "required": ["action", "target", "reason"],
                        "additionalProperties": False,
                    },
                },
            },
            "required": ["verdict", "confidence", "summary", "evidence", "mitre_techniques", "recommended_actions"],
            "additionalProperties": False,
        },
    },
}

_API_DROP = {"minLength", "maxLength", "minimum", "maximum", "maxItems"}


def _strip(schema: Any) -> Any:
    if isinstance(schema, dict):
        return {k: _strip(v) for k, v in schema.items() if k not in _API_DROP}
    if isinstance(schema, list):
        return [_strip(v) for v in schema]
    return schema


READ_TOOLS = frozenset({"search_logs", "get_user", "get_login_history", "lookup_ip", "check_domain"})
ACTION_TOOLS = frozenset(ACTIONS)


def api_definitions(allowed: set[str] | frozenset[str] | None = None) -> list[dict[str, Any]]:
    """Tool definitions for the Messages API, in a fixed order (keeps the prompt cache stable).

    Only `allowed` tools are offered; the loop still re-checks every call.
    """
    return [
        {"name": name, "description": spec["description"],
         "input_schema": _strip(copy.deepcopy(spec["input_schema"])), "strict": True}
        for name, spec in TOOL_SCHEMAS.items()
        if allowed is None or name in allowed
    ]


@dataclass(frozen=True)
class ToolContext:
    """Everything a tool may know about the run. Built by the loop, never by the model."""
    tenant_id: str
    alert: dict
    store: DataStore


@dataclass
class ToolOutcome:
    ok: bool
    content: dict

    def as_text(self) -> str:
        return json.dumps(self.content, sort_keys=True)


class ToolInputError(ValueError):
    pass


def validate_input(name: str, tool_input: Any) -> dict:
    if name not in TOOL_SCHEMAS:
        raise ToolInputError(f"Unknown tool '{name}'. Available: {', '.join(TOOL_SCHEMAS)}.")
    if not isinstance(tool_input, dict):
        raise ToolInputError("Tool input must be a JSON object.")
    try:
        jsonschema.validate(tool_input, TOOL_SCHEMAS[name]["input_schema"])
    except jsonschema.ValidationError as e:
        where = "/".join(str(p) for p in e.absolute_path) or "input"
        raise ToolInputError(f"Invalid {where}: {e.message}") from None
    return tool_input


def execute(ctx: ToolContext, name: str, tool_input: Any) -> ToolOutcome:
    """Validate, then run one read-only tool. Never raises for bad model input."""
    if name == VERDICT_TOOL or name in ACTION_TOOLS:
        # The loop handles these; reaching here means a programming error.
        raise RuntimeError(f"{name} is never executed directly")
    try:
        args = validate_input(name, tool_input)
        return ToolOutcome(True, _HANDLERS[name](ctx, args))
    except ToolInputError as e:
        return ToolOutcome(False, {"error": str(e)})


# ---------------------------------------------------------------- handlers

def _iso(value: str, field: str) -> str:
    try:
        d = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ToolInputError(f"Invalid {field}: '{value}' is not an ISO 8601 timestamp.") from None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _search_logs(ctx: ToolContext, a: dict) -> dict:
    since = _iso(a["since"], "since") if a.get("since") else None
    until = _iso(a["until"], "until") if a.get("until") else None
    limit = a.get("limit", MAX_RESULTS)
    rows = ctx.store.search_events(
        ctx.tenant_id, user=a.get("user"), source=a.get("source"), contains=a.get("contains"),
        since=since, until=until, limit=limit + 1,
    )
    return {"events": rows[:limit], "count": min(len(rows), limit), "truncated": len(rows) > limit}


def _get_user(ctx: ToolContext, a: dict) -> dict:
    user = ctx.store.get_user(ctx.tenant_id, a["username"])
    return {"found": False, "username": a["username"]} if user is None else {"found": True, "user": user}


def _get_login_history(ctx: ToolContext, a: dict) -> dict:
    logins = ctx.store.get_logins(ctx.tenant_id, a["username"])
    if logins is None:
        return {"found": False, "username": a["username"]}
    limit = a.get("limit", 30)
    recent = logins[-limit:]
    return {"found": True, "username": a["username"], "attempts": recent,
            "returned": len(recent), "total_available": len(logins)}


def _lookup_ip(ctx: ToolContext, a: dict) -> dict:
    try:
        ip = str(ipaddress.ip_address(a["ip"].strip()))
    except ValueError:
        raise ToolInputError(f"Invalid ip: '{a['ip']}' is not an IP address.") from None
    intel = ctx.store.lookup_ip(ip)
    return {"ip": ip, "found": False, "reputation": "unknown"} if intel is None else {"ip": ip, "found": True, **intel}


_DOMAIN_RE = re.compile(r"^(?=.{3,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _check_domain(ctx: ToolContext, a: dict) -> dict:
    domain = a["domain"].strip().lower().rstrip(".")
    if domain.startswith(("http://", "https://")):
        domain = domain.split("://", 1)[1].split("/", 1)[0]
    if not _DOMAIN_RE.match(domain):
        raise ToolInputError(f"Invalid domain: '{a['domain']}'. Pass a bare domain like example.com.")
    intel = ctx.store.lookup_domain(domain)
    if intel is None:
        return {"domain": domain, "found": False, "reputation": "unknown"}
    out = {"domain": domain, "found": True, **intel}
    try:
        registered = datetime.fromisoformat(intel["registered"]).replace(tzinfo=timezone.utc)
        alert_time = datetime.fromisoformat(ctx.alert["created_at"].replace("Z", "+00:00"))
        out["age_days_at_alert_time"] = (alert_time - registered).days
    except (KeyError, ValueError):
        pass
    return out


_HANDLERS: dict[str, Callable[[ToolContext, dict], dict]] = {
    "search_logs": _search_logs,
    "get_user": _get_user,
    "get_login_history": _get_login_history,
    "lookup_ip": _lookup_ip,
    "check_domain": _check_domain,
}
