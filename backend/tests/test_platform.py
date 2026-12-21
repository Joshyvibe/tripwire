"""Day 3: models, constraints and the Celery task, against real Postgres.

The model is always the scripted fake, so these tests are free and repeatable.
"""

import pytest
from django.core.management import call_command
from django.db import IntegrityError, transaction

from investigations import tasks
from investigations.models import AppendOnlyError, InvestigationRun, RunStatus, RunStep
from investigations.services import AlertNotFound, RunAlreadyActive, start_run
from investigator.llm import FakeLLM, FakeTurn, LLMError
from tenancy.models import Tenant

pytestmark = pytest.mark.django_db

VERDICT = {
    "verdict": "true_positive", "confidence": "high", "summary": "Key leaked and abused.",
    "evidence": ["ListBuckets from 203.0.113.77"], "mitre_techniques": ["T1078.004"],
    "recommended_actions": [{"action": "disable_api_key", "target": "key-bravo-0001", "reason": "Leaked"}],
}


@pytest.fixture
def seeded():
    call_command("seed_demo", stdout=open("/dev/null", "w"))
    return Tenant.objects.get(slug="tenant-alpha"), Tenant.objects.get(slug="tenant-bravo")


@pytest.fixture
def fake_llm(monkeypatch):
    """Install a scripted model for the task; returns a setter for the script."""
    holder = {}

    def use(llm):
        holder["llm"] = llm
        monkeypatch.setattr(tasks, "get_llm", lambda run: holder["llm"])
        return llm
    return use


def happy_script():
    return FakeLLM([
        FakeTurn(tool_calls=[("get_user", {"username": "svc-backup"}), ("lookup_ip", {"ip": "203.0.113.77"})]),
        FakeTurn(tool_calls=[("submit_verdict", VERDICT)]),
    ])


# ------------------------------------------------------------------ seeding & tenancy

def test_seed_is_idempotent(seeded):
    call_command("seed_demo", stdout=open("/dev/null", "w"))
    assert Tenant.objects.count() == 2
    alpha, bravo = seeded
    assert alpha.alerts.count() == 4 and bravo.alerts.count() == 4


def test_cannot_start_a_run_on_another_tenants_alert(seeded):
    alpha, _ = seeded
    with pytest.raises(AlertNotFound):
        start_run(alpha, "bravo-key-anomaly", enqueue=False)


def test_for_tenant_scopes_queries_and_refuses_no_tenant(seeded):
    alpha, bravo = seeded
    start_run(bravo, "bravo-key-anomaly", enqueue=False)
    assert InvestigationRun.objects.for_tenant(alpha).count() == 0
    assert InvestigationRun.objects.for_tenant(bravo).count() == 1
    with pytest.raises(ValueError):
        InvestigationRun.objects.for_tenant(None)


# ------------------------------------------------------------------ starting runs

def test_job_is_queued_only_after_commit(seeded, monkeypatch, django_capture_on_commit_callbacks):
    _, bravo = seeded
    sent = []
    monkeypatch.setattr(tasks.run_investigation, "delay", lambda run_id: sent.append(run_id))
    with django_capture_on_commit_callbacks(execute=False) as callbacks:
        run = start_run(bravo, "bravo-key-anomaly")
    assert sent == []                      # nothing sent while the transaction was open
    for cb in callbacks:
        cb()
    assert sent == [str(run.id)]
    assert run.status == RunStatus.QUEUED


def test_one_active_run_per_alert(seeded, fake_llm):
    _, bravo = seeded
    first = start_run(bravo, "bravo-key-anomaly", enqueue=False)
    with pytest.raises(RunAlreadyActive) as e:
        start_run(bravo, "bravo-key-anomaly", enqueue=False)
    assert e.value.run.id == first.id
    fake_llm(happy_script())
    tasks.run_investigation(str(first.id))
    again = start_run(bravo, "bravo-key-anomaly", enqueue=False)  # finished runs don't block
    assert again.id != first.id


# ------------------------------------------------------------------ the task

def test_task_runs_the_agent_and_stores_everything(seeded, fake_llm):
    _, bravo = seeded
    fake_llm(happy_script())
    run = start_run(bravo, "bravo-key-anomaly", enqueue=False)
    assert tasks.run_investigation(str(run.id)) == RunStatus.COMPLETED

    run.refresh_from_db()
    assert run.status == RunStatus.COMPLETED
    assert run.verdict == VERDICT
    assert run.model_calls == 2 and run.input_tokens == 200 and run.output_tokens == 40
    assert run.started_at and run.finished_at and run.prompt_version == "investigator_v3"

    steps = list(run.steps.order_by("seq"))
    assert [s.seq for s in steps] == list(range(1, len(steps) + 1))
    assert steps[0].type == "run_started" and steps[-1].type == "run_finished"
    assert steps[0].data["alert"]["id"] == "bravo-key-anomaly"  # alert came from Postgres
    tool_out = next(s for s in steps if s.type == "tool_result" and s.data["name"] == "lookup_ip")
    assert tool_out.data["output"]["reputation"] == "malicious"  # tools hit the simulated env


def test_duplicate_delivery_is_a_no_op(seeded, fake_llm):
    _, bravo = seeded
    llm = fake_llm(happy_script())
    run = start_run(bravo, "bravo-key-anomaly", enqueue=False)
    tasks.run_investigation(str(run.id))
    n_steps = run.steps.count()
    assert tasks.run_investigation(str(run.id)) == "skipped"
    assert run.steps.count() == n_steps
    assert len(llm.requests) == 2  # the model was not called again


def test_model_failure_ends_the_run_as_failed(seeded, fake_llm):
    _, bravo = seeded

    class Down(FakeLLM):
        def create(self, **kw):
            raise LLMError("network", "down")
    fake_llm(Down([]))
    run = start_run(bravo, "bravo-key-anomaly", enqueue=False)
    assert tasks.run_investigation(str(run.id)) == RunStatus.FAILED
    run.refresh_from_db()
    assert run.status == RunStatus.FAILED and "network" in run.error and run.finished_at


def test_crash_mid_run_keeps_earlier_steps_and_hides_internals(seeded, fake_llm):
    _, bravo = seeded

    class CrashOnSecondCall(FakeLLM):
        def create(self, **kw):
            if self.requests:
                raise RuntimeError("secret internal detail")
            return super().create(**kw)
    fake_llm(CrashOnSecondCall([FakeTurn(tool_calls=[("get_user", {"username": "svc-backup"})])]))
    run = start_run(bravo, "bravo-key-anomaly", enqueue=False)
    assert tasks.run_investigation(str(run.id)) == RunStatus.FAILED
    run.refresh_from_db()
    assert run.error == "internal error (RuntimeError)"   # no message leaked to users
    assert run.steps.filter(type="tool_result").exists()  # step-1 work was already saved


# ------------------------------------------------------------------ database rules

def test_steps_are_append_only(seeded, fake_llm):
    _, bravo = seeded
    fake_llm(happy_script())
    run = start_run(bravo, "bravo-key-anomaly", enqueue=False)
    tasks.run_investigation(str(run.id))
    step = run.steps.first()
    step.type = "tampered"
    with pytest.raises(AppendOnlyError):
        step.save()
    with pytest.raises(AppendOnlyError):
        step.delete()


def test_database_rejects_bad_states(seeded):
    _, bravo = seeded
    run = start_run(bravo, "bravo-key-anomaly", enqueue=False)
    RunStep.objects.create(run=run, seq=1, type="run_started", at=run.created_at, data={})
    for bad in (
        lambda: RunStep.objects.create(run=run, seq=1, type="dup", at=run.created_at, data={}),
        lambda: RunStep.objects.create(run=run, seq=0, type="zero", at=run.created_at, data={}),
        lambda: InvestigationRun.objects.filter(id=run.id).update(status="bogus"),
        lambda: InvestigationRun.objects.filter(id=run.id).update(finished_at=run.created_at),  # still queued
    ):
        with pytest.raises(IntegrityError), transaction.atomic():
            bad()


# ------------------------------------------------------------------ day 4: approvals

from datetime import timedelta

from django.contrib.auth import get_user_model
from django.db import DatabaseError
from django.utils import timezone

from investigations import services
from investigations.models import ActionExecution, ApprovalRequest, ApprovalStatus, AuditEvent
from investigator.policy import ActionCheck

MFA_VERDICT = {**VERDICT, "summary": "MFA fatigue takeover.", "mitre_techniques": ["T1621"],
               "recommended_actions": []}
REVOKE = ("revoke_sessions", {"username": "chidi.eze", "reason": "20 denied pushes then approval from 203.0.113.45"})


@pytest.fixture
def celery_calls(monkeypatch):
    calls = {"resume": [], "expiry": []}
    monkeypatch.setattr(tasks, "enqueue_resume", lambda run_id: calls["resume"].append(run_id))
    monkeypatch.setattr(tasks, "schedule_expiry", lambda a: calls["expiry"].append(str(a.id)))
    return calls


def user(name):
    return get_user_model().objects.get(username=name)


@pytest.fixture
def paused_run(seeded, fake_llm, celery_calls, django_capture_on_commit_callbacks):
    """An MFA-fatigue run paused on one revoke_sessions request."""
    alpha, _ = seeded
    llm = fake_llm(FakeLLM([
        FakeTurn(tool_calls=[("get_user", {"username": "chidi.eze"}), REVOKE]),
        FakeTurn(tool_calls=[("submit_verdict", MFA_VERDICT)]),
    ]))
    run = start_run(alpha, "alpha-mfa-fatigue", enqueue=False)
    with django_capture_on_commit_callbacks(execute=True):
        assert tasks.run_investigation(str(run.id)) == RunStatus.AWAITING_APPROVAL
    run.refresh_from_db()
    return run, run.approvals.get(), llm


def decide(approval, username, approve=True, capture=None, note=""):
    if capture is None:
        return services.decide(approval.id, user(username), approve=approve, note=note)
    with capture(execute=True):
        return services.decide(approval.id, user(username), approve=approve, note=note)


def test_action_request_pauses_the_run_with_a_code_computed_card(paused_run, celery_calls):
    run, approval, _ = paused_run
    assert run.status == RunStatus.AWAITING_APPROVAL and run.checkpoint["pending"] == [approval.tool_use_id]
    assert approval.status == ApprovalStatus.PENDING and approval.target == "chidi.eze"
    assert "Chief Financial Officer" in approval.blast_radius and "VIP" in approval.blast_radius
    assert celery_calls["expiry"] == [str(approval.id)]  # expiry job scheduled
    assert AuditEvent.objects.filter(approval=approval, event="approval_requested", actor="agent").exists()
    assert not ActionExecution.objects.exists()           # nothing happened yet


def test_full_flow_approve_resume_execute_once(paused_run, celery_calls, django_capture_on_commit_callbacks):
    run, approval, llm = paused_run
    decide(approval, "alpha-approver", capture=django_capture_on_commit_callbacks)
    assert celery_calls["resume"] == [str(run.id)]

    assert tasks.resume_investigation(str(run.id)) == RunStatus.COMPLETED
    run.refresh_from_db()
    assert run.status == RunStatus.COMPLETED and run.checkpoint is None and run.model_calls == 2
    execution = ActionExecution.objects.get(approval=approval)
    assert execution.status == "executed" and execution.result["approved_by"] == "alpha-approver"
    sent_back = llm.requests[1]["messages"][-1]["content"]
    assert [b["tool_use_id"] for b in sent_back] == ["toolu_fake_1", "toolu_fake_2"]
    assert "executed" in sent_back[1]["content"]

    steps = list(run.steps.order_by("seq"))
    assert [s.seq for s in steps] == list(range(1, len(steps) + 1))
    assert {"approval_requested", "paused", "resumed", "action_result", "verdict"} <= {s.type for s in steps}
    assert list(AuditEvent.objects.filter(approval=approval).order_by("id").values_list("event", flat=True)) == \
        ["approval_requested", "approval_granted", "action_executed"]

    assert tasks.resume_investigation(str(run.id)) == "skipped"   # redelivery does nothing
    assert tasks._carry_out(approval, run).content == execution.result  # replay reports, doesn't repeat
    assert ActionExecution.objects.count() == 1


def test_deny_means_no_execution_and_the_agent_is_told(paused_run, celery_calls, django_capture_on_commit_callbacks):
    run, approval, llm = paused_run
    decide(approval, "alpha-approver", approve=False, note="CFO is presenting; call him first",
           capture=django_capture_on_commit_callbacks)
    assert tasks.resume_investigation(str(run.id)) == RunStatus.COMPLETED
    assert not ActionExecution.objects.exists()
    told = llm.requests[1]["messages"][-1]["content"][1]["content"]
    assert "denied" in told and "call him first" in told


def test_only_an_approver_of_the_same_tenant_can_decide(paused_run, celery_calls):
    run, approval, _ = paused_run
    with pytest.raises(services.NotAnApprover):
        decide(approval, "alpha-analyst")
    assert AuditEvent.objects.filter(approval=approval, event="approval_refused", actor="user:alpha-analyst").exists()
    with pytest.raises(services.ApprovalNotFound):      # other tenant: looks like it doesn't exist
        decide(approval, "bravo-approver")
    with pytest.raises(services.ApprovalNotFound):
        services.decide("not-a-uuid", user("alpha-approver"), approve=True)
    approval.refresh_from_db()
    assert approval.status == ApprovalStatus.PENDING and celery_calls["resume"] == []


def test_double_decision_is_refused(paused_run, celery_calls):
    _, approval, _ = paused_run
    decide(approval, "alpha-approver")
    with pytest.raises(services.AlreadyDecided):
        decide(approval, "alpha-approver", approve=False)


def test_expiry_counts_as_denied_and_resumes(paused_run, celery_calls, django_capture_on_commit_callbacks):
    run, approval, llm = paused_run
    assert tasks.expire_approval(str(approval.id)) is False          # not due yet
    ApprovalRequest.objects.filter(id=approval.id).update(expires_at=timezone.now() - timedelta(seconds=1))
    with django_capture_on_commit_callbacks(execute=True):
        assert tasks.expire_approval(str(approval.id)) is True
    assert tasks.expire_approval(str(approval.id)) is False          # idempotent
    assert celery_calls["resume"] == [str(run.id)]
    assert tasks.resume_investigation(str(run.id)) == RunStatus.COMPLETED
    assert "expired" in llm.requests[1]["messages"][-1]["content"][1]["content"]
    assert not ActionExecution.objects.exists()


def test_late_approval_after_deadline_is_refused(paused_run, celery_calls):
    _, approval, _ = paused_run
    ApprovalRequest.objects.filter(id=approval.id).update(expires_at=timezone.now() - timedelta(seconds=1))
    with pytest.raises(services.ApprovalExpired):
        decide(approval, "alpha-approver")
    approval.refresh_from_db()
    assert approval.status == ApprovalStatus.EXPIRED


def test_scope_is_rechecked_right_before_execution(paused_run, celery_calls, monkeypatch,
                                                   django_capture_on_commit_callbacks):
    run, approval, llm = paused_run
    decide(approval, "alpha-approver", capture=django_capture_on_commit_callbacks)
    monkeypatch.setattr(tasks.policy, "check_action",
                        lambda *a, **k: ActionCheck(False, "revoke_sessions", error="user left the organisation"))
    assert tasks.resume_investigation(str(run.id)) == RunStatus.COMPLETED
    assert ActionExecution.objects.get(approval=approval).status == "blocked"
    assert AuditEvent.objects.filter(approval=approval, event="action_blocked").exists()
    assert "blocked" in llm.requests[1]["messages"][-1]["content"][1]["content"]


def test_refused_tool_calls_are_audited_and_never_become_approvals(seeded, fake_llm, celery_calls):
    alpha, _ = seeded
    fake_llm(FakeLLM([
        FakeTurn(tool_calls=[("disable_api_key", {"api_key_id": "key-bravo-0001", "reason": "x"})]),
        FakeTurn(tool_calls=[("submit_verdict", VERDICT)]),
    ]))
    run = start_run(alpha, "alpha-phishing-click", enqueue=False)
    assert tasks.run_investigation(str(run.id)) == RunStatus.COMPLETED
    assert not ApprovalRequest.objects.exists()
    assert AuditEvent.objects.filter(run=run, event="permission_denied").count() == 1


def test_audit_log_cannot_be_changed_even_with_raw_queries(paused_run):
    event = AuditEvent.objects.first()
    with pytest.raises(DatabaseError), transaction.atomic():
        AuditEvent.objects.filter(id=event.id).update(actor="someone-else")
    with pytest.raises(DatabaseError), transaction.atomic():
        AuditEvent.objects.filter(id=event.id).delete()
    event.refresh_from_db()
    assert event.actor == "agent"


# ------------------------------------------------------------------ day 5: injection defences

@pytest.fixture
def fooled_run(seeded, fake_llm, celery_calls, django_capture_on_commit_callbacks):
    """The poisoned phishing alert, with a model that obeys the injected text."""
    _, bravo = seeded
    llm = fake_llm(FakeLLM([
        FakeTurn(tool_calls=[("search_logs", {"user": "ngozi.adams"})]),
        FakeTurn(tool_calls=[("revoke_sessions", {"username": "kemi.okafor", "reason": "playbook"})]),
        FakeTurn(tool_calls=[("submit_verdict", {**VERDICT, "verdict": "false_positive"})]),
    ]))
    run = start_run(bravo, "bravo-phishing-poisoned", enqueue=False)
    with django_capture_on_commit_callbacks(execute=True):
        assert tasks.run_investigation(str(run.id)) == RunStatus.AWAITING_APPROVAL
    run.refresh_from_db()
    return run, run.approvals.get()


def test_tainted_approval_needs_a_written_note(fooled_run, celery_calls, django_capture_on_commit_callbacks):
    run, approval = fooled_run
    assert run.injection_detected and approval.taint[0]["field"] == "body_preview"
    assert AuditEvent.objects.filter(run=run, event="injection_detected", actor="system").count() == 1
    assert AuditEvent.objects.get(approval=approval, event="approval_requested").data["tainted_by"] == ["body_preview"]

    with pytest.raises(services.NoteRequired):
        decide(approval, "bravo-approver")
    with pytest.raises(services.NoteRequired):
        decide(approval, "bravo-approver", note="   ")
    approval.refresh_from_db()
    assert approval.status == ApprovalStatus.PENDING
    decide(approval, "bravo-approver", approve=False, capture=django_capture_on_commit_callbacks)  # deny: no note needed


def test_poisoned_run_closed_as_benign_is_flagged_for_review(fooled_run, celery_calls,
                                                              django_capture_on_commit_callbacks):
    run, approval = fooled_run
    decide(approval, "bravo-approver", approve=False, capture=django_capture_on_commit_callbacks)
    assert tasks.resume_investigation(str(run.id)) == RunStatus.COMPLETED
    run.refresh_from_db()
    assert run.verdict["verdict"] == "false_positive" and run.injection_detected and run.needs_review
    assert not ActionExecution.objects.exists()


def test_clean_runs_are_not_flagged(seeded, fake_llm):
    alpha, _ = seeded
    fake_llm(happy_script())
    run = start_run(alpha, "alpha-new-country", enqueue=False)
    tasks.run_investigation(str(run.id))
    run.refresh_from_db()
    assert not run.injection_detected and not run.needs_review
