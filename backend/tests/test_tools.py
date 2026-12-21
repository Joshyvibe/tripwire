import json

import pytest

from investigator import tools as T
from investigator.datastore import FixtureStore

STORE = FixtureStore()


def ctx(tenant="tenant-alpha", alert_id="alpha-mfa-fatigue"):
    return T.ToolContext(tenant, STORE.get_alert(tenant, alert_id), STORE)


# ---------------------------------------------------------------- tenant isolation

def test_tools_only_see_the_runs_tenant():
    # A bravo user does not exist from inside an alpha run, whatever the model asks.
    out = T.execute(ctx("tenant-alpha"), "get_user", {"username": "musa.ibrahim"})
    assert out.ok and out.content == {"found": False, "username": "musa.ibrahim"}
    out = T.execute(ctx("tenant-alpha"), "get_login_history", {"username": "musa.ibrahim"})
    assert out.content["found"] is False


def test_log_search_never_returns_another_tenants_events():
    out = T.execute(ctx("tenant-alpha"), "search_logs", {"contains": "key-bravo-0001"})
    assert out.ok and out.content["events"] == []
    everything = T.execute(ctx("tenant-alpha"), "search_logs", {})
    assert everything.content["events"]
    assert all(e["id"].startswith("a-") for e in everything.content["events"])


def test_model_cannot_pass_a_tenant():
    out = T.execute(ctx(), "get_user", {"username": "musa.ibrahim", "tenant_id": "tenant-bravo"})
    assert not out.ok and "additional" in out.content["error"].lower()


def test_cross_tenant_alert_lookup_looks_like_not_found():
    assert STORE.get_alert("tenant-alpha", "bravo-key-anomaly") is None
    assert STORE.get_alert("tenant-unknown", "alpha-mfa-fatigue") is None


# ---------------------------------------------------------------- validation

@pytest.mark.parametrize("name,args,needle", [
    ("drop_tables", {}, "unknown tool"),
    ("get_user", {}, "required"),
    ("get_user", {"username": ""}, "non-empty"),
    ("lookup_ip", {"ip": "not-an-ip"}, "not an ip"),
    ("check_domain", {"domain": "bad domain!"}, "invalid domain"),
    ("search_logs", {"limit": 500}, "maximum"),
    ("search_logs", {"source": "printer"}, "is not one of"),
    ("search_logs", {"since": "yesterday"}, "iso 8601"),
])
def test_bad_input_becomes_an_error_result_not_an_exception(name, args, needle):
    out = T.execute(ctx(), name, args)
    assert not out.ok
    assert needle in out.content["error"].lower()


def test_verdict_schema_rejects_unknown_actions():
    with pytest.raises(T.ToolInputError):
        T.validate_input(T.VERDICT_TOOL, {
            "verdict": "true_positive", "confidence": "high", "summary": "x", "evidence": [],
            "mitre_techniques": [], "recommended_actions": [{"action": "delete_user", "target": "x", "reason": "y"}],
        })


# ---------------------------------------------------------------- behaviour

def test_login_history_shows_the_mfa_fatigue_pattern():
    out = T.execute(ctx(), "get_login_history", {"username": "chidi.eze", "limit": 21})
    attempts = out.content["attempts"]
    assert len(attempts) == 21
    assert sum(a["result"] == "failure" for a in attempts) == 20
    assert attempts[-1] == {**attempts[-1], "result": "success", "ip": "203.0.113.45"}


def test_search_filters_and_truncation():
    out = T.execute(ctx(), "search_logs", {"user": "chidi.eze", "source": "idp"})
    assert {e["action"] for e in out.content["events"]} == {"session_created", "mfa_device_registered"}
    out = T.execute(ctx(), "search_logs", {"limit": 2})
    assert out.content["count"] == 2 and out.content["truncated"] is True
    out = T.execute(ctx(), "search_logs", {"since": "2026-12-11T02:35:00Z", "until": "2026-12-11T02:37:00Z"})
    assert [e["action"] for e in out.content["events"]] == ["mfa_device_registered"]


def test_intel_lookups_normalise_and_compute_domain_age():
    ip = T.execute(ctx(), "lookup_ip", {"ip": " 203.0.113.45 "})
    assert ip.content["reputation"] == "malicious"
    unknown = T.execute(ctx(), "lookup_ip", {"ip": "192.0.2.1"})
    assert unknown.ok and unknown.content["found"] is False
    dom = T.execute(ctx("tenant-alpha", "alpha-phishing-click"), "check_domain",
                    {"domain": "https://A1phalogistics-login.example.net/sso"})
    assert dom.content["domain"] == "a1phalogistics-login.example.net"
    assert dom.content["age_days_at_alert_time"] == 9


def test_results_are_copies_not_the_store_itself():
    out = T.execute(ctx(), "get_user", {"username": "chidi.eze"})
    out.content["user"]["vip"] = False
    assert STORE.get_user("tenant-alpha", "chidi.eze")["vip"] is True


def test_api_definitions_are_strict_and_stable():
    defs = T.api_definitions()
    assert [d["name"] for d in defs] == list(T.TOOL_SCHEMAS)
    assert all(d["strict"] and d["input_schema"]["additionalProperties"] is False for d in defs)
    assert json.dumps(defs) == json.dumps(T.api_definitions())  # byte-identical → prompt cache friendly
