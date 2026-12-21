"""Tripwire's own records: alerts, investigation runs and their steps.

Rules live in the database where they can, so a bug in Python can't break them:
- one copy of each source alert per tenant            (unique tenant + external_id)
- at most one queued/running investigation per alert   (partial unique index)
- only known run statuses and severities               (check constraints)
- step numbers unique within a run and start at 1      (unique + check)
"""

import uuid
from datetime import datetime

from django.conf import settings
from django.db import models
from django.db.models import Q

from tenancy.models import Tenant, TenantScopedQuerySet


class Severity(models.TextChoices):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Alert(models.Model):
    # No separate index: the (tenant, external_id) unique index already starts with tenant.
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, related_name="alerts", db_index=False)
    external_id = models.CharField(max_length=64, help_text="The alert's id in the source system")
    type = models.CharField(max_length=40)
    severity = models.CharField(max_length=10, choices=Severity.choices)
    title = models.CharField(max_length=300)
    description = models.TextField(blank=True)
    entities = models.JSONField(default=dict)
    occurred_at = models.DateTimeField(help_text="When the source system raised the alert")
    received_at = models.DateTimeField(auto_now_add=True)

    objects = TenantScopedQuerySet.as_manager()

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["tenant", "external_id"], name="alert_unique_per_tenant"),
            models.CheckConstraint(condition=Q(severity__in=Severity.values), name="alert_severity_valid"),
        ]
        indexes = [models.Index(fields=["tenant", "-occurred_at"], name="alert_tenant_recent")]

    def __str__(self) -> str:
        return f"{self.tenant.slug}/{self.external_id}"

    def as_agent_dict(self) -> dict:
        """The alert in the shape the investigator expects."""
        return {
            "id": self.external_id,
            "tenant_id": self.tenant.slug,
            "type": self.type,
            "severity": self.severity,
            "created_at": self.occurred_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "title": self.title,
            "description": self.description,
            "entities": self.entities,
        }


class RunStatus(models.TextChoices):
    QUEUED = "queued"
    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    BUDGET_EXCEEDED = "budget_exceeded"
    NO_VERDICT = "no_verdict"
    REFUSED = "refused"
    FAILED = "failed"
    NOT_FOUND = "not_found"


ACTIVE_STATUSES = [RunStatus.QUEUED, RunStatus.RUNNING, RunStatus.AWAITING_APPROVAL]
FINISHED_STATUSES = [s for s in RunStatus.values if s not in ACTIVE_STATUSES]


class InvestigationRun(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, related_name="runs", db_index=False)  # covered by run_tenant_recent
    alert = models.ForeignKey(Alert, on_delete=models.PROTECT, related_name="runs")
    status = models.CharField(max_length=24, choices=RunStatus.choices, default=RunStatus.QUEUED)

    # What the run was configured with, so results can be compared later.
    model = models.CharField(max_length=60)
    effort = models.CharField(max_length=10)
    max_steps = models.PositiveSmallIntegerField()
    prompt_version = models.CharField(max_length=40, blank=True)

    # Saved conversation and counters while paused for approval (see investigator/loop.py).
    checkpoint = models.JSONField(null=True, blank=True)

    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True,
                                     related_name="+", help_text="Who clicked Investigate (empty for CLI runs)")

    # Set by code, not by the model (investigator/injection.py).
    injection_detected = models.BooleanField(default=False)
    needs_review = models.BooleanField(default=False)

    # Outcome.
    verdict = models.JSONField(null=True, blank=True)
    error = models.TextField(blank=True)
    model_calls = models.PositiveIntegerField(default=0)
    input_tokens = models.PositiveBigIntegerField(default=0)
    output_tokens = models.PositiveBigIntegerField(default=0)
    cache_read_tokens = models.PositiveBigIntegerField(default=0)
    cache_write_tokens = models.PositiveBigIntegerField(default=0)
    cost_usd = models.DecimalField(max_digits=10, decimal_places=6, null=True, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    objects = TenantScopedQuerySet.as_manager()

    class Meta:
        constraints = [
            models.CheckConstraint(condition=Q(status__in=RunStatus.values), name="run_status_valid"),
            # Double-clicks and retries can't start a second investigation of the same alert.
            models.UniqueConstraint(fields=["alert"], condition=Q(status__in=ACTIVE_STATUSES),
                                    name="one_active_run_per_alert"),
            models.CheckConstraint(
                condition=Q(finished_at__isnull=True) | Q(status__in=FINISHED_STATUSES),
                name="run_finished_only_when_done"),
        ]
        indexes = [models.Index(fields=["tenant", "-created_at"], name="run_tenant_recent")]

    def __str__(self) -> str:
        return f"run {self.id} ({self.status})"


class AppendOnlyError(RuntimeError):
    pass


class RunStep(models.Model):
    """One thing that happened during a run. Written once, never changed."""

    run = models.ForeignKey(InvestigationRun, on_delete=models.PROTECT, related_name="steps",
                            db_index=False)  # covered by the (run, seq) unique index
    seq = models.PositiveIntegerField()
    type = models.CharField(max_length=32)
    at = models.DateTimeField()
    data = models.JSONField(default=dict)

    class Meta:
        constraints = [
            # Also serves as the index for "steps of run X in order" / "after seq N".
            models.UniqueConstraint(fields=["run", "seq"], name="step_seq_unique_per_run"),
            models.CheckConstraint(condition=Q(seq__gte=1), name="step_seq_positive"),
        ]
        ordering = ["run", "seq"]

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise AppendOnlyError("Run steps are append-only")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise AppendOnlyError("Run steps are append-only")

    @staticmethod
    def parse_at(value: str) -> datetime:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))


# --------------------------------------------------------------------------- approvals

class ApprovalStatus(models.TextChoices):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"


class ApprovalRequest(models.Model):
    """An action the agent asked for. Nothing happens until a human approves it."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, related_name="approvals")
    run = models.ForeignKey(InvestigationRun, on_delete=models.PROTECT, related_name="approvals",
                            db_index=False)  # covered by (run, tool_use_id)
    tool_use_id = models.CharField(max_length=100)
    action = models.CharField(max_length=40)
    target = models.CharField(max_length=253)
    arguments = models.JSONField()
    agent_reason = models.TextField(help_text="Written by the model: untrusted, shown as such")
    blast_radius = models.TextField(help_text="Computed by code from directory data")
    taint = models.JSONField(default=list, blank=True,
                             help_text="Attacker-controlled fields that contain the target. Non-empty = approval needs a note")
    status = models.CharField(max_length=10, choices=ApprovalStatus.choices, default=ApprovalStatus.PENDING)
    requested_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    decided_at = models.DateTimeField(null=True, blank=True)
    decided_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True,
                                   related_name="+")
    decision_note = models.TextField(blank=True)

    objects = TenantScopedQuerySet.as_manager()

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["run", "tool_use_id"], name="approval_unique_per_tool_call"),
            models.CheckConstraint(condition=Q(status__in=ApprovalStatus.values), name="approval_status_valid"),
            # Pending means undecided; a human decision always records who and when.
            models.CheckConstraint(
                condition=(Q(status="pending", decided_at__isnull=True, decided_by__isnull=True)
                           | Q(status="expired", decided_at__isnull=False, decided_by__isnull=True)
                           | Q(status__in=["approved", "denied"], decided_at__isnull=False, decided_by__isnull=False)),
                name="approval_decision_consistent"),
        ]
        indexes = [models.Index(fields=["tenant", "status", "-requested_at"], name="approval_tenant_queue")]

    def __str__(self) -> str:
        return f"{self.action} {self.target} ({self.status})"


class ActionExecution(models.Model):
    """The record that an approved action was carried out. At most one per approval."""

    approval = models.OneToOneField(ApprovalRequest, on_delete=models.PROTECT, related_name="execution")
    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, related_name="+")
    status = models.CharField(max_length=20)  # executed | blocked
    result = models.JSONField()
    executed_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.CheckConstraint(condition=Q(status__in=["executed", "blocked"]),
                                              name="execution_status_valid")]


# --------------------------------------------------------------------------- audit log

class AuditEvent(models.Model):
    """Who did what, when. A database trigger rejects UPDATE and DELETE (migration 0003)."""

    tenant = models.ForeignKey(Tenant, on_delete=models.PROTECT, related_name="audit_events", db_index=False)
    run = models.ForeignKey(InvestigationRun, on_delete=models.PROTECT, null=True, blank=True, related_name="+")
    approval = models.ForeignKey(ApprovalRequest, on_delete=models.PROTECT, null=True, blank=True, related_name="+")
    actor = models.CharField(max_length=100)  # "agent", "system", or "user:<username>"
    event = models.CharField(max_length=40)
    data = models.JSONField(default=dict)
    at = models.DateTimeField(auto_now_add=True)

    objects = TenantScopedQuerySet.as_manager()

    class Meta:
        indexes = [models.Index(fields=["tenant", "-at"], name="audit_tenant_recent")]
