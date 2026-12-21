"""Make the audit log append-only at the database level.

Application code never updates or deletes audit events, but that's a promise in
Python. This trigger makes it a rule in Postgres: any UPDATE or DELETE on the
table fails, whoever sends it (a bug, a shell session, a compromised app user).
Reversible: the reverse SQL drops the trigger and function.
"""

from django.db import migrations

FORWARD = """
CREATE FUNCTION tripwire_reject_audit_change() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit events are append-only (% blocked)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_event_append_only
    BEFORE UPDATE OR DELETE ON investigations_auditevent
    FOR EACH ROW EXECUTE FUNCTION tripwire_reject_audit_change();
"""

REVERSE = """
DROP TRIGGER IF EXISTS audit_event_append_only ON investigations_auditevent;
DROP FUNCTION IF EXISTS tripwire_reject_audit_change();
"""


class Migration(migrations.Migration):
    dependencies = [("investigations", "0002_approvals_and_audit")]
    operations = [migrations.RunSQL(FORWARD, REVERSE)]
