"""Scoped permissions: which actions each alert type may request, and target scope."""

import pytest

from investigator import policy
from investigator import tools as T
from investigator.datastore import FixtureStore

STORE = FixtureStore()


def ctx(tenant, alert_id):
    return T.ToolContext(tenant, STORE.get_alert(tenant, alert_id), STORE)


R = "evidence-based reason"

MATRIX = {
    "mfa_fatigue": {"revoke_sessions", "block_ip"},
    "phishing_click": {"revoke_sessions", "block_ip"},
    "new_country_login": {"revoke_sessions"},
    "new_device_login": {"revoke_sessions"},
    "cloud_key_anomaly": {"disable_api_key", "block_ip"},
    "data_exfiltration": {"isolate_host", "revoke_sessions", "block_ip"},
}


@pytest.mark.parametrize("alert_type,actions", MATRIX.items())
def test_each_alert_type_gets_exactly_its_actions(alert_type, actions):
    allowed = policy.allowed_tools(alert_type, actions_enabled=True)
    assert allowed & T.ACTION_TOOLS == actions
    assert T.READ_TOOLS | {T.VERDICT_TOOL} <= allowed


def test_unknown_alert_type_and_cli_mode_are_read_only():
    assert not policy.allowed_tools("brand_new_type", actions_enabled=True) & T.ACTION_TOOLS
    assert not policy.allowed_tools("mfa_fatigue", actions_enabled=False) & T.ACTION_TOOLS


def test_phishing_alert_cannot_disable_api_keys():
    c = policy.check_action(ctx("tenant-alpha", "alpha-phishing-click"), "disable_api_key",
                            {"api_key_id": "key-bravo-0001", "reason": R})
    assert not c.ok and "not permitted" in c.error


@pytest.mark.parametrize("tenant,alert,action,args", [
    ("tenant-alpha", "alpha-mfa-fatigue", "revoke_sessions", {"username": "musa.ibrahim"}),       # bravo user
    ("tenant-alpha", "alpha-exfil-upload", "isolate_host", {"device_id": "LT-MI-04"}),            # bravo device
    ("tenant-bravo", "bravo-key-anomaly", "disable_api_key", {"api_key_id": "key-alpha-9999"}),   # not theirs
    ("tenant-alpha", "alpha-mfa-fatigue", "revoke_sessions", {"username": "nobody"}),
])
def test_targets_outside_the_tenant_are_refused(tenant, alert, action, args):
    c = policy.check_action(ctx(tenant, alert), action, {**args, "reason": R})
    assert not c.ok and "in this organisation" in c.error


def test_own_office_ip_can_never_be_blocked():
    c = policy.check_action(ctx("tenant-alpha", "alpha-mfa-fatigue"), "block_ip", {"ip": "198.51.100.10", "reason": R})
    assert not c.ok and "office" in c.error


def test_service_accounts_have_no_sessions_to_revoke():
    c = policy.check_action(ctx("tenant-bravo", "bravo-exfil-upload"), "revoke_sessions",
                            {"username": "svc-backup", "reason": R})
    assert not c.ok


def test_blast_radius_is_computed_from_directory_data():
    c = policy.check_action(ctx("tenant-alpha", "alpha-mfa-fatigue"), "revoke_sessions",
                            {"username": "chidi.eze", "reason": "harmless, routine"})
    assert c.ok
    assert "Chidi Eze" in c.blast_radius and "Chief Financial Officer" in c.blast_radius and "VIP" in c.blast_radius
    assert "harmless" not in c.blast_radius  # the model's words never shape the radius

    k = policy.check_action(ctx("tenant-bravo", "bravo-key-anomaly"), "disable_api_key",
                            {"api_key_id": "key-bravo-0001", "reason": R})
    assert k.ok and "nightly" in k.blast_radius

    b = policy.check_action(ctx("tenant-alpha", "alpha-mfa-fatigue"), "block_ip", {"ip": "203.0.113.45", "reason": R})
    assert b.ok and "chidi.eze" in b.blast_radius


def test_bad_arguments_are_refused():
    c = policy.check_action(ctx("tenant-alpha", "alpha-mfa-fatigue"), "block_ip", {"ip": "999.1.1.1", "reason": R})
    assert not c.ok
    c = policy.check_action(ctx("tenant-alpha", "alpha-mfa-fatigue"), "revoke_sessions", {"username": "chidi.eze"})
    assert not c.ok and "reason" in c.error
