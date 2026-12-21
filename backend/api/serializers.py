"""What the API sends and accepts. Every field a client can't set is read-only."""

import re

from rest_framework import serializers

from investigations.models import Alert, ApprovalRequest, InvestigationRun, RunStep, Severity
from investigator.policy import ALERT_TYPE_ACTIONS

ENTITY_KEYS = {"user", "ip", "domain", "device", "api_key_id"}
EXTERNAL_ID = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


class AlertSerializer(serializers.ModelSerializer):
    latest_run = serializers.SerializerMethodField()

    class Meta:
        model = Alert
        fields = ["external_id", "type", "severity", "title", "description", "entities",
                  "occurred_at", "received_at", "latest_run"]
        read_only_fields = fields

    def get_latest_run(self, alert):
        run = getattr(alert, "latest", None)
        if run is None:
            return None
        return {"id": str(run.id), "status": run.status, "needs_review": run.needs_review,
                "verdict": (run.verdict or {}).get("verdict")}


class IngestAlertSerializer(serializers.Serializer):
    """An alert pushed by a security tool. Strict: unknown fields are rejected."""

    external_id = serializers.CharField(max_length=64)
    type = serializers.ChoiceField(choices=sorted(ALERT_TYPE_ACTIONS))
    severity = serializers.ChoiceField(choices=Severity.values)
    title = serializers.CharField(max_length=300)
    description = serializers.CharField(max_length=4000, allow_blank=True, required=False, default="")
    entities = serializers.DictField(child=serializers.CharField(max_length=253), allow_empty=True)
    occurred_at = serializers.DateTimeField()

    def validate(self, data):
        unknown = set(self.initial_data) - set(self.fields)
        if unknown:
            raise serializers.ValidationError({"unknown_fields": sorted(unknown)})
        return data

    def validate_external_id(self, v):
        if not EXTERNAL_ID.match(v):
            raise serializers.ValidationError("Use letters, digits and . _ : - only.")
        return v

    def validate_entities(self, v):
        bad = set(v) - ENTITY_KEYS
        if bad:
            raise serializers.ValidationError(f"Unknown entity keys: {sorted(bad)}")
        return v


class ApprovalSerializer(serializers.ModelSerializer):
    run_id = serializers.UUIDField(source="run.id", read_only=True)
    alert = serializers.CharField(source="run.alert.external_id", read_only=True)
    decided_by = serializers.CharField(source="decided_by.username", read_only=True, default=None)

    class Meta:
        model = ApprovalRequest
        fields = ["id", "run_id", "alert", "action", "target", "agent_reason", "blast_radius", "taint",
                  "status", "requested_at", "expires_at", "decided_at", "decided_by", "decision_note"]
        read_only_fields = fields


class RunSerializer(serializers.ModelSerializer):
    alert = serializers.SerializerMethodField()
    requested_by = serializers.CharField(source="requested_by.username", read_only=True, default=None)

    class Meta:
        model = InvestigationRun
        fields = ["id", "status", "alert", "requested_by", "model", "effort", "prompt_version", "verdict",
                  "error", "model_calls", "input_tokens", "output_tokens", "cache_read_tokens",
                  "cache_write_tokens", "cost_usd", "injection_detected", "needs_review",
                  "created_at", "started_at", "finished_at"]
        read_only_fields = fields

    def get_alert(self, run):
        a = run.alert
        return {"external_id": a.external_id, "type": a.type, "severity": a.severity, "title": a.title}


class StepSerializer(serializers.ModelSerializer):
    class Meta:
        model = RunStep
        fields = ["seq", "type", "at", "data"]
        read_only_fields = fields


class DecisionSerializer(serializers.Serializer):
    note = serializers.CharField(max_length=2000, allow_blank=True, required=False, default="")
