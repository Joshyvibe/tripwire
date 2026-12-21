"""Load the two demo tenants, their 8 alerts and demo users. Safe to run repeatedly."""

import os
from datetime import datetime

from django.core.management.base import BaseCommand
from django.db import transaction

from django.contrib.auth import get_user_model

from investigations.adapters import simulated_environment
from investigations.models import Alert
from tenancy.models import Membership, Role, Tenant

NAMES = {"tenant-alpha": "Alpha Logistics", "tenant-bravo": "BravoPay"}


class Command(BaseCommand):
    help = "Create demo tenants and alerts (idempotent)."

    @transaction.atomic
    def handle(self, *args, **opts):
        env = simulated_environment()
        for slug in env.tenant_ids():
            tenant, _ = Tenant.objects.update_or_create(slug=slug, defaults={"name": NAMES.get(slug, slug)})
            for a in env.list_alerts(slug):
                Alert.objects.update_or_create(
                    tenant=tenant, external_id=a["id"],
                    defaults={
                        "type": a["type"], "severity": a["severity"], "title": a["title"],
                        "description": a["description"], "entities": a["entities"],
                        "occurred_at": datetime.fromisoformat(a["created_at"].replace("Z", "+00:00")),
                    },
                )
            short = slug.removeprefix("tenant-")
            for role in (Role.ANALYST, Role.APPROVER):
                user, _ = get_user_model().objects.get_or_create(username=f"{short}-{role}")
                # Demo password from backend/.env, never hard-coded. Without one, nobody can sign in.
                password = os.environ.get("DEMO_PASSWORD", "")
                if password:
                    user.set_password(password)
                else:
                    user.set_unusable_password()
                user.save()
                Membership.objects.update_or_create(user=user, tenant=tenant, defaults={"role": role})
            self.stdout.write(f"{slug}: {Alert.objects.for_tenant(tenant).count()} alerts, "
                              f"users {short}-analyst / {short}-approver")
