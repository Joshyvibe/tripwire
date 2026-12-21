"""REST API: tenant isolation, roles, CSRF, ingestion. Real Postgres, fake model, no cost."""

import json

import pytest
from django.contrib.auth import get_user_model
from django.core.management import call_command
from rest_framework.test import APIClient

from investigations import tasks
from investigations.models import Alert, AuditEvent, InvestigationRun
from investigator.llm import FakeLLM, FakeTurn
from tenancy.models import IngestToken, Tenant

pytestmark = pytest.mark.django_db

A, B = "/api/tenants/tenant-alpha", "/api/tenants/tenant-bravo"
VERDICT = {"verdict": "true_positive", "confidence": "high", "summary": "Takeover.", "evidence": ["x"],
           "mitre_techniques": ["T1621"], "recommended_actions": []}
REVOKE = ("revoke_sessions", {"username": "chidi.eze", "reason": "MFA fatigue takeover"})


@pytest.fixture
def seeded(monkeypatch):
    call_command("seed_demo", stdout=open("/dev/null", "w"))
    monkeypatch.setattr(tasks, "enqueue_resume", lambda run_id: None)
    monkeypatch.setattr(tasks, "schedule_expiry", lambda a: None)
    monkeypatch.setattr(tasks.run_investigation, "delay", lambda run_id: None)
    return Tenant.objects.get(slug="tenant-alpha"), Tenant.objects.get(slug="tenant-bravo")


def as_user(name, csrf=False):
    c = APIClient(enforce_csrf_checks=csrf)
    c.force_login(get_user_model().objects.get(username=name))
    return c


@pytest.fixture
def paused(seeded, monkeypatch, django_capture_on_commit_callbacks):
    """An alpha MFA run paused on one approval, started through the API."""
    llm = FakeLLM([FakeTurn(tool_calls=[REVOKE]), FakeTurn(tool_calls=[("submit_verdict", VERDICT)])])
    monkeypatch.setattr(tasks, "get_llm", lambda run: llm)
    r = as_user("alpha-analyst").post(f"{A}/alerts/alpha-mfa-fatigue/investigate")
    assert r.status_code == 202
    run_id = r.json()["run"]["id"]
    with django_capture_on_commit_callbacks(execute=True):
        tasks.run_investigation(run_id)
    run = InvestigationRun.objects.get(id=run_id)
    return run, run.approvals.get()


# ------------------------------------------------------------------ auth

def test_everything_needs_login(seeded):
    c = APIClient()
    for url in ["/api/auth/me", f"{A}/alerts", f"{A}/runs", f"{A}/approvals"]:
        assert c.get(url).status_code == 403


def test_login_is_csrf_protected_and_errors_reveal_nothing(seeded):
    u = get_user_model().objects.get(username="alpha-analyst")
    u.set_password("correct horse battery staple")
    u.save()
    c = APIClient(enforce_csrf_checks=True)
    assert c.post("/api/auth/login", {"username": "alpha-analyst", "password": "x"}, format="json").status_code == 403
    c.get("/api/auth/csrf")
    h = {"HTTP_X_CSRFTOKEN": c.cookies["csrftoken"].value}
    wrong_pw = c.post("/api/auth/login", {"username": "alpha-analyst", "password": "x"}, format="json", **h)
    no_user = c.post("/api/auth/login", {"username": "nobody", "password": "x"}, format="json", **h)
    assert wrong_pw.status_code == no_user.status_code == 400 and wrong_pw.json() == no_user.json()
    ok = c.post("/api/auth/login", {"username": "alpha-analyst", "password": "correct horse battery staple"},
                format="json", **{"HTTP_X_CSRFTOKEN": c.cookies["csrftoken"].value})
    assert ok.status_code == 200
    assert ok.json()["memberships"] == [{"tenant": "tenant-alpha", "name": "Alpha Logistics", "role": "analyst"}]


def test_login_is_rate_limited(seeded):
    c = APIClient()
    codes = [c.post("/api/auth/login", {"username": "x", "password": "y"}, format="json").status_code for _ in range(11)]
    assert codes[-1] == 429 and codes[0] == 400


# ------------------------------------------------------------------ tenant isolation

def test_another_tenant_gets_404_everywhere(paused):
    run, approval = paused
    bravo = as_user("bravo-approver")
    urls_get = [f"{A}/alerts", f"{A}/runs", f"{A}/approvals", f"{A}/runs/{run.id}", f"{A}/runs/{run.id}/steps",
                f"{B}/runs/{run.id}", f"{B}/runs/{run.id}/steps"]          # alpha's run under bravo's slug too
    for url in urls_get:
        assert bravo.get(url).status_code == 404, url
    for url in [f"{A}/alerts/alpha-mfa-fatigue/investigate", f"{B}/alerts/alpha-mfa-fatigue/investigate",
                f"{A}/approvals/{approval.id}/approve", f"{B}/approvals/{approval.id}/approve"]:
        assert bravo.post(url, {"note": "x"}, format="json").status_code == 404, url
    approval.refresh_from_db()
    assert approval.status == "pending"
    assert as_user("alpha-analyst").get("/api/tenants/tenant-nope/alerts").status_code == 404


def test_lists_only_show_own_tenant(seeded):
    alerts = as_user("bravo-analyst").get(f"{B}/alerts").json()["alerts"]
    assert alerts and all(a["external_id"].startswith("bravo-") for a in alerts)


# ------------------------------------------------------------------ runs and steps

def test_investigate_records_who_and_refuses_a_second_active_run(paused):
    run, _ = paused
    assert run.requested_by.username == "alpha-analyst"
    assert AuditEvent.objects.filter(run=run, event="run_requested", actor="user:alpha-analyst").exists()
    again = as_user("alpha-analyst").post(f"{A}/alerts/alpha-mfa-fatigue/investigate")
    assert again.status_code == 409 and again.json()["run_id"] == str(run.id)


def test_steps_replay_after_a_sequence_number(paused):
    run, _ = paused
    c = as_user("alpha-analyst")
    every = c.get(f"{A}/runs/{run.id}/steps").json()
    seqs = [s["seq"] for s in every["steps"]]
    assert seqs == list(range(1, len(seqs) + 1)) and every["last_seq"] == seqs[-1]
    later = c.get(f"{A}/runs/{run.id}/steps?after_seq=3").json()
    assert [s["seq"] for s in later["steps"]] == seqs[3:]
    assert c.get(f"{A}/runs/{run.id}/steps?after_seq=abc").json()["steps"][0]["seq"] == 1
    detail = c.get(f"{A}/runs/{run.id}").json()
    assert detail["run"]["status"] == "awaiting_approval" and detail["approvals"][0]["target"] == "chidi.eze"


# ------------------------------------------------------------------ approvals

def test_approval_rules_over_the_api(paused):
    run, approval = paused
    url = f"{A}/approvals/{approval.id}"
    assert as_user("alpha-analyst").post(f"{url}/approve").status_code == 403
    approver = as_user("alpha-approver", csrf=True)
    assert approver.post(f"{url}/approve").status_code == 403          # no CSRF token
    approver.get("/api/auth/csrf")
    h = {"HTTP_X_CSRFTOKEN": approver.cookies["csrftoken"].value}
    ok = approver.post(f"{url}/approve", {"note": "confirmed by phone"}, format="json", **h)
    assert ok.status_code == 200 and ok.json()["approval"]["decided_by"] == "alpha-approver"
    assert approver.post(f"{url}/deny", {}, format="json", **h).status_code == 409
    assert AuditEvent.objects.get(approval=approval, event="approval_granted").data["via"] == "api"


def test_client_cannot_set_fields_it_does_not_own(paused):
    _, approval = paused
    r = as_user("alpha-approver").post(f"{A}/approvals/{approval.id}/approve",
                                       {"note": "ok", "status": "denied", "decided_by": 999, "target": "x"},
                                       format="json")
    approval.refresh_from_db()
    assert r.status_code == 200 and approval.status == "approved" and approval.target == "chidi.eze"


# ------------------------------------------------------------------ ingestion

def ingest(token, body, raw=None):
    return APIClient().post("/api/ingest/alerts", data=raw or json.dumps(body), content_type="application/json",
                            HTTP_AUTHORIZATION=f"Bearer {token}" if token else "")


GOOD = {"external_id": "siem-9001", "type": "mfa_fatigue", "severity": "high", "title": "MFA spam",
        "description": "Many pushes", "entities": {"user": "chidi.eze", "ip": "203.0.113.45"},
        "occurred_at": "2026-12-17T10:00:00Z"}


def test_ingest_is_token_scoped_and_idempotent(seeded):
    alpha, bravo = seeded
    tok, raw = IngestToken.issue(alpha, "siem")
    assert tok.token_hash != raw and raw not in str(IngestToken.objects.values_list())
    first, again = ingest(raw, GOOD), ingest(raw, GOOD)
    assert first.status_code == 201 and again.status_code == 200 and again.json()["created"] is False
    assert Alert.objects.filter(external_id="siem-9001").count() == 1
    assert Alert.objects.get(external_id="siem-9001").tenant == alpha
    assert AuditEvent.objects.filter(event="alert_ingested", actor=f"ingest:{tok.prefix}").count() == 1
    # Same external id from bravo's token is a different alert in bravo.
    _, raw_b = IngestToken.issue(bravo, "siem")
    assert ingest(raw_b, GOOD).status_code == 201 and Alert.objects.filter(external_id="siem-9001").count() == 2


@pytest.mark.parametrize("change", [
    {"tenant": "tenant-bravo"},                       # can't choose the tenant
    {"type": "made_up"}, {"severity": "apocalyptic"},
    {"entities": {"password": "x"}}, {"external_id": "has spaces"},
    {"occurred_at": "yesterday"}, {"title": "x" * 301},
])
def test_ingest_rejects_bad_bodies(seeded, change):
    _, raw = IngestToken.issue(seeded[0], "siem")
    assert ingest(raw, {**GOOD, **change}).status_code == 400


def test_ingest_auth_and_size(seeded):
    alpha, _ = seeded
    tok, raw = IngestToken.issue(alpha, "siem")
    assert ingest(None, GOOD).status_code == 401
    assert ingest("tw_ingest_wrong", GOOD).status_code == 401
    assert ingest(raw, None, raw=json.dumps({**GOOD, "description": "x" * 70000})).status_code == 413
    tok.revoked_at = tok.created_at
    tok.save()
    assert ingest(raw, GOOD).status_code == 401


# --------------------------------------------------------------------------- health

@pytest.mark.django_db
def test_health_is_public_and_checks_postgres_and_redis():
    r = APIClient().get("/api/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"}


@pytest.mark.django_db
@pytest.mark.parametrize("broken", ["_postgres_ok", "_redis_ok"])
def test_health_reports_unavailable_without_saying_why(monkeypatch, broken):
    from api import views

    def boom():
        raise ConnectionError("connection refused to 10.0.0.5:5432 user=tripwire")

    monkeypatch.setattr(views, broken, boom)
    r = APIClient().get("/api/health")
    assert r.status_code == 503
    assert r.json() == {"status": "unavailable"}          # no hostnames, ports or errors leak out


# --- Overview (dashboard) -------------------------------------------------------------------------

def test_overview_counts_only_my_tenant(paused):
    """Alpha has one paused run with one pending approval; bravo has nothing. Neither sees the other."""
    alpha = as_user("alpha-analyst").get(f"{A}/overview").json()
    assert alpha["counts"]["pending_approvals"] == 1
    assert alpha["counts"]["active_runs"] == 1
    assert [r["alert"]["external_id"] for r in alpha["recent_runs"]] == ["alpha-mfa-fatigue"]

    bravo = as_user("bravo-analyst").get(f"{B}/overview").json()
    assert bravo["counts"]["pending_approvals"] == 0
    assert bravo["counts"]["active_runs"] == 0
    assert bravo["recent_runs"] == []


def test_overview_of_another_tenant_is_404(seeded):
    assert as_user("alpha-analyst").get(f"{B}/overview").status_code == 404
    assert APIClient().get(f"{A}/overview").status_code == 403


def test_overview_open_alerts_drop_when_a_run_completes(seeded):
    alpha, _ = seeded
    before = as_user("alpha-analyst").get(f"{A}/overview").json()["counts"]["open_alerts"]
    alert = Alert.objects.for_tenant(alpha).get(external_id="alpha-mfa-fatigue")
    InvestigationRun.objects.create(tenant=alpha, alert=alert, status="completed", model="m", effort="medium",
                                    max_steps=10, injection_detected=True, needs_review=True)
    after = as_user("alpha-analyst").get(f"{A}/overview").json()["counts"]
    assert after["open_alerts"] == before - 1
    assert after["injection_runs_7d"] == 1
    assert after["needs_review"] == 1


# ------------------------------------------------------------------ CLI

def test_cli_approval_commands_work_end_to_end(paused):
    """The operator commands the run-and-test guide uses: list, refuse wrong users, decide once."""
    import io
    from django.core.management.base import CommandError
    run, approval = paused

    def cli(*args):
        out = io.StringIO()
        call_command(*args, stdout=out)
        return out.getvalue()

    listed = cli("approvals", "--tenant", "tenant-alpha")
    assert str(approval.id) in listed and "written by the AI" in listed and "expires:" in listed
    assert "No approval requests." in cli("approvals", "--tenant", "tenant-bravo")
    with pytest.raises(CommandError, match="approver role"):
        cli("approve", str(approval.id), "--as", "alpha-analyst")
    with pytest.raises(CommandError, match="No such approval request"):
        cli("approve", str(approval.id), "--as", "bravo-approver")
    assert cli("approve", str(approval.id), "--as", "alpha-approver", "--note", "Verified").startswith("approved")
    with pytest.raises(CommandError, match="Already decided"):
        cli("approve", str(approval.id), "--as", "alpha-approver")
    assert "decided:" in cli("approvals", "--tenant", "tenant-alpha", "--all")
