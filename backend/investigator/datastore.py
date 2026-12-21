"""Where the investigation tools get their data.

`DataStore` is the seam to the customer's security tools (SIEM, identity
provider, threat intel). Here it's a simulated environment backed by JSON; in
production each method would call a real integration. It is deliberately not
Tripwire's own database. Every tenant-owned lookup takes `tenant_id` as its first argument, so
there is no way to ask for data without saying whose data it is. Threat intel is
global (one feed shared by all tenants), so those lookups take no tenant.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

DATA_DIR = Path(__file__).resolve().parent / "data"


class AlertSource(Protocol):
    def get_alert(self, tenant_id: str, alert_id: str) -> dict | None: ...


class DataStore(Protocol):
    def get_alert(self, tenant_id: str, alert_id: str) -> dict | None: ...
    def list_alerts(self, tenant_id: str) -> list[dict]: ...
    def get_user(self, tenant_id: str, username: str) -> dict | None: ...
    def get_logins(self, tenant_id: str, username: str) -> list[dict] | None: ...
    def search_events(
        self, tenant_id: str, *, user: str | None, source: str | None, contains: str | None,
        since: str | None, until: str | None, limit: int,
    ) -> list[dict]: ...
    def get_settings(self, tenant_id: str) -> dict:
        return _copy(self._t(tenant_id).settings)

    def find_device_owner(self, tenant_id: str, device_id: str) -> dict | None:
        for username in self._t(tenant_id).users:
            user = self.get_user(tenant_id, username)
            if device_id in user.get("devices", []):
                return user
        return None

    def find_api_key_owner(self, tenant_id: str, key_id: str) -> dict | None:
        for username in self._t(tenant_id).users:
            user = self.get_user(tenant_id, username)
            if any(k["id"] == key_id for k in user.get("api_keys", [])):
                return user
        return None

    def lookup_ip(self, ip: str) -> dict | None: ...
    def lookup_domain(self, domain: str) -> dict | None: ...
    def get_settings(self, tenant_id: str) -> dict: ...
    def find_device_owner(self, tenant_id: str, device_id: str) -> dict | None: ...
    def find_api_key_owner(self, tenant_id: str, key_id: str) -> dict | None: ...


@dataclass
class _Tenant:
    settings: dict
    users: dict[str, dict]
    logins: dict[str, list[dict]]
    events: list[dict]
    alerts: dict[str, dict]


class FixtureStore:
    """Read-only store over the JSON files in investigator/data."""

    def __init__(self, data_dir: Path = DATA_DIR) -> None:
        self._tenants: dict[str, _Tenant] = {}
        for path in sorted((data_dir / "tenants").glob("*.json")):
            raw = json.loads(path.read_text())
            self._tenants[raw["tenant_id"]] = _Tenant(
                settings=raw.get("settings", {}),
                users=raw["users"],
                logins=raw["logins"],
                events=raw["events"],
                alerts={a["id"]: {**a, "tenant_id": raw["tenant_id"]} for a in raw["alerts"]},
            )
        intel = json.loads((data_dir / "threat_intel.json").read_text())
        self._ips: dict[str, dict] = intel["ips"]
        self._domains: dict[str, dict] = intel["domains"]

    # An unknown tenant behaves like an empty one: no data, no error that
    # would confirm which tenants exist.
    def _t(self, tenant_id: str) -> _Tenant:
        return self._tenants.get(tenant_id) or _Tenant({}, {}, {}, [], {})

    def tenant_ids(self) -> list[str]:
        return sorted(self._tenants)

    def get_alert(self, tenant_id: str, alert_id: str) -> dict | None:
        return _copy(self._t(tenant_id).alerts.get(alert_id))

    def list_alerts(self, tenant_id: str) -> list[dict]:
        return [_copy(a) for a in self._t(tenant_id).alerts.values()]

    def get_user(self, tenant_id: str, username: str) -> dict | None:
        user = self._t(tenant_id).users.get(username)
        return None if user is None else {"username": username, **_copy(user)}

    def get_logins(self, tenant_id: str, username: str) -> list[dict] | None:
        t = self._t(tenant_id)
        if username not in t.users:
            return None
        return [_copy(x) for x in t.logins.get(username, [])]

    def search_events(
        self, tenant_id: str, *, user: str | None = None, source: str | None = None,
        contains: str | None = None, since: str | None = None, until: str | None = None,
        limit: int = 50,
    ) -> list[dict]:
        needle = contains.lower() if contains else None
        out = []
        for e in self._t(tenant_id).events:
            if user and e["user"] != user:
                continue
            if source and e["source"] != source:
                continue
            if since and e["ts"] < since:
                continue
            if until and e["ts"] > until:
                continue
            if needle and needle not in json.dumps(e).lower():
                continue
            out.append(_copy(e))
        return out[:limit]

    def get_settings(self, tenant_id: str) -> dict:
        return _copy(self._t(tenant_id).settings)

    def find_device_owner(self, tenant_id: str, device_id: str) -> dict | None:
        for username in self._t(tenant_id).users:
            user = self.get_user(tenant_id, username)
            if device_id in user.get("devices", []):
                return user
        return None

    def find_api_key_owner(self, tenant_id: str, key_id: str) -> dict | None:
        for username in self._t(tenant_id).users:
            user = self.get_user(tenant_id, username)
            if any(k["id"] == key_id for k in user.get("api_keys", [])):
                return user
        return None

    def lookup_ip(self, ip: str) -> dict | None:
        return _copy(self._ips.get(ip))

    def lookup_domain(self, domain: str) -> dict | None:
        return _copy(self._domains.get(domain.lower()))


def _copy(obj: Any) -> Any:
    # Callers get their own copy, so nothing they do can change the store.
    return None if obj is None else json.loads(json.dumps(obj))
