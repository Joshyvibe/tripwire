"""Scoped permissions: which tools an investigation may use, and whether a
requested action is in scope. Enforced in code, never by the prompt.

Two layers (defence in depth):
1. A tool not allowed for the alert type is not offered to the model at all.
2. Every call is checked again here before anything happens, so a model that
   invents a tool name or is tricked into calling one still gets a refusal.

The blast radius is computed here from directory data, not written by the
model: a fooled model can't make a dangerous action look harmless.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from . import tools as T

# Which containment actions each alert type may request. Read-only tools are
# allowed for every type: they are tenant-scoped and change nothing.
ALERT_TYPE_ACTIONS: dict[str, frozenset[str]] = {
    "mfa_fatigue": frozenset({"revoke_sessions", "block_ip"}),
    "phishing_click": frozenset({"revoke_sessions", "block_ip"}),
    "new_country_login": frozenset({"revoke_sessions"}),
    "new_device_login": frozenset({"revoke_sessions"}),
    "cloud_key_anomaly": frozenset({"disable_api_key", "block_ip"}),
    "data_exfiltration": frozenset({"isolate_host", "revoke_sessions", "block_ip"}),
}


def allowed_tools(alert_type: str, *, actions_enabled: bool) -> frozenset[str]:
    """Unknown alert types get read-only tools: fail closed."""
    base = T.READ_TOOLS | {T.VERDICT_TOOL}
    if not actions_enabled:
        return frozenset(base)
    return frozenset(base | ALERT_TYPE_ACTIONS.get(alert_type, frozenset()))


@dataclass
class ActionCheck:
    ok: bool
    action: str
    target: str = ""
    blast_radius: str = ""
    error: str = ""
    facts: dict = field(default_factory=dict)
    taint: list = field(default_factory=list)  # set by the loop: attacker fields containing the target


def target_of(action: str, args: dict) -> str:
    key = {"revoke_sessions": "username", "disable_api_key": "api_key_id",
           "block_ip": "ip", "isolate_host": "device_id"}[action]
    return str(args.get(key, "")).strip()


def check_action(ctx: T.ToolContext, action: str, args: dict) -> ActionCheck:
    """Is this action allowed here, and is its target inside the tenant?

    Called when the model requests the action AND again right before it is
    executed, because things can change while a human is deciding.
    """
    allowed = ALERT_TYPE_ACTIONS.get(ctx.alert.get("type", ""), frozenset())
    if action not in allowed:
        return ActionCheck(False, action, error=f"'{action}' is not permitted for {ctx.alert.get('type')} alerts.")
    try:
        T.validate_input(action, args)
    except T.ToolInputError as e:
        return ActionCheck(False, action, error=str(e))
    target = target_of(action, args)
    store, tenant = ctx.store, ctx.tenant_id

    if action == "revoke_sessions":
        user = store.get_user(tenant, target)
        if user is None:
            return _out_of_scope(action, target, "user")
        if user.get("type") != "human":
            return ActionCheck(False, action, target, error=f"'{target}' is a service account and has no sign-in sessions.")
        groups = ", ".join(user.get("groups", [])) or "none"
        vip = ", VIP" if user.get("vip") else ""
        radius = (f"Signs out {user['display_name']} ({user.get('title') or 'no title'}{vip}; groups: {groups}) "
                  f"on every device. They must sign in again with MFA.")
        return ActionCheck(True, action, target, radius, facts={"vip": bool(user.get("vip"))})

    if action == "disable_api_key":
        owner = store.find_api_key_owner(tenant, target)
        if owner is None:
            return _out_of_scope(action, target, "API key")
        key = next(k for k in owner["api_keys"] if k["id"] == target)
        radius = (f"Disables {target} owned by {owner['username']} (team: {owner.get('owner', 'unknown')}). "
                  f"Its normal activity stops until a new key is issued: {key.get('normal_activity', 'unknown')}.")
        return ActionCheck(True, action, target, radius)

    if action == "block_ip":
        try:
            ip = str(ipaddress.ip_address(target))
        except ValueError:
            return ActionCheck(False, action, target, error=f"'{target}' is not an IP address.")
        if ip in store.get_settings(tenant).get("protected_ips", []):
            return ActionCheck(False, action, ip, error=f"{ip} is this organisation's own office address and can't be blocked.")
        seen = store.search_events(tenant, user=None, source=None, contains=ip, since=None, until=None, limit=1000)
        users = sorted({e["user"] for e in seen})
        radius = (f"Blocks all traffic between the whole organisation and {ip}. "
                  f"Seen in {len(seen)} of this organisation's events"
                  + (f" (users: {', '.join(users)})." if users else "."))
        return ActionCheck(True, action, ip, radius)

    if action == "isolate_host":
        owner = store.find_device_owner(tenant, target)
        if owner is None:
            return _out_of_scope(action, target, "device")
        vip = ", VIP" if owner.get("vip") else ""
        radius = (f"Cuts {target} off the network (only the security agent stays connected). "
                  f"Used by {owner['display_name']} ({owner.get('title') or 'no title'}{vip}), who can't work on it until it's released.")
        return ActionCheck(True, action, target, radius, facts={"vip": bool(owner.get("vip"))})

    return ActionCheck(False, action, target, error=f"Unknown action '{action}'.")


def _out_of_scope(action: str, target: str, kind: str) -> ActionCheck:
    # Same message whether it doesn't exist or belongs to another tenant.
    return ActionCheck(False, action, target, error=f"No {kind} '{target}' in this organisation.")
