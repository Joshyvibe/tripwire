"""Adapters that plug Django into the framework-free `investigator` package.

The agent core never imports Django. It talks to small interfaces
(AlertSource, StepSink, ActionGate), and these classes implement them on Postgres.
"""

from __future__ import annotations

from datetime import timedelta
from functools import lru_cache

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from investigator.datastore import FixtureStore
from investigator.policy import ActionCheck
from investigator.steps import Step

from .models import Alert, ApprovalRequest, AuditEvent, InvestigationRun, RunStep


class DbAlertSource:
    """Reads the alert from Postgres, scoped to the run's tenant."""

    def get_alert(self, tenant_id: str, alert_id: str) -> dict | None:
        alert = (Alert.objects.select_related("tenant")
                 .filter(tenant__slug=tenant_id, external_id=alert_id).first())
        return None if alert is None else alert.as_agent_dict()


class DbStepSink:
    """Writes each step as its own row the moment it happens.

    Autocommit means every step is durable on its own: if the worker dies at
    step 7, steps 1-6 are already saved and visible. Refused tool calls are
    also written to the audit log.
    """

    def __init__(self, run: InvestigationRun) -> None:
        self.run = run

    def emit(self, step: Step) -> None:
        if step.run_id != str(self.run.id):
            raise ValueError("step belongs to a different run")
        row = RunStep.objects.create(run=self.run, seq=step.seq, type=step.type,
                                     at=RunStep.parse_at(step.at), data=step.data)
        from api.live import publish_step  # after the row is saved; sent after commit
        publish_step(self.run.id, {"seq": row.seq, "type": row.type, "at": step.at, "data": step.data})
        if step.type == "permission_denied":
            AuditEvent.objects.create(tenant_id=self.run.tenant_id, run=self.run, actor="agent",
                                      event="permission_denied", data=step.data)
        elif step.type == "injection_detected":
            AuditEvent.objects.create(tenant_id=self.run.tenant_id, run=self.run, actor="system",
                                      event="injection_detected",
                                      data={k: step.data.get(k) for k in ("source", "field", "rules", "excerpt")})


class DbActionGate:
    """Turns the agent's action request into a pending ApprovalRequest."""

    def __init__(self, run: InvestigationRun) -> None:
        self.run = run

    def request(self, *, tool_use_id: str, action: str, args: dict, check: ActionCheck) -> str:
        from .tasks import schedule_expiry  # avoid an import cycle at module load

        with transaction.atomic():
            approval = ApprovalRequest.objects.create(
                tenant_id=self.run.tenant_id, run=self.run, tool_use_id=tool_use_id,
                action=action, target=check.target, arguments=args,
                agent_reason=str(args.get("reason", "")), blast_radius=check.blast_radius, taint=check.taint,
                expires_at=timezone.now() + timedelta(seconds=settings.TRIPWIRE_APPROVAL_TTL_SECONDS),
            )
            AuditEvent.objects.create(tenant_id=self.run.tenant_id, run=self.run, approval=approval,
                                      actor="agent", event="approval_requested",
                                      data={"action": action, "target": check.target,
                                            "tainted_by": [t["field"] for t in check.taint]})
            transaction.on_commit(lambda: schedule_expiry(approval))
        return str(approval.id)


@lru_cache(maxsize=1)
def simulated_environment() -> FixtureStore:
    """The fake security tools (SIEM, identity provider, threat intel).

    In production these would be integrations with the customer's real tools;
    they are deliberately not Tripwire's own database.
    """
    return FixtureStore()
