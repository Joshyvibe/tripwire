"""Simulated execution of containment actions.

In production each of these would call a real integration (identity provider,
cloud IAM, firewall, EDR). Here they only describe what would have happened,
so nothing real can ever be touched.
"""

from __future__ import annotations

from .datastore import DataStore
from .policy import target_of


def simulate(store: DataStore, tenant_id: str, action: str, args: dict) -> dict:
    target = target_of(action, args)
    if action == "revoke_sessions":
        sessions = store.search_events(tenant_id, user=target, source="idp", contains="session_created",
                                       since=None, until=None, limit=1000)
        detail = f"Revoked {len(sessions)} active session(s); {target} is signed out everywhere."
    elif action == "disable_api_key":
        detail = f"Disabled {target}. Further requests with it will be rejected."
    elif action == "block_ip":
        detail = f"Added {target} to the organisation-wide block list."
    elif action == "isolate_host":
        detail = f"Isolated {target}; only the security agent can reach it."
    else:
        raise ValueError(f"unknown action {action}")
    return {"status": "executed", "simulated": True, "detail": detail}
