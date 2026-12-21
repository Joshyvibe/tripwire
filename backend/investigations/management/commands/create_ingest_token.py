"""Issue an ingest token for a tenant. The token is printed once and never stored in plain text."""

from django.core.management.base import BaseCommand, CommandError

from tenancy.models import IngestToken, Tenant


class Command(BaseCommand):
    help = "Create an API token a security tool can use to send alerts to one tenant."

    def add_arguments(self, p):
        p.add_argument("--tenant", required=True)
        p.add_argument("--name", required=True, help="Which tool uses it, e.g. 'siem'")

    def handle(self, *args, **o):
        tenant = Tenant.objects.filter(slug=o["tenant"]).first()
        if tenant is None:
            raise CommandError("No such tenant")
        token, raw = IngestToken.issue(tenant, o["name"])
        self.stdout.write(f"Token for {tenant.slug} ({token.name}). Shown once, store it safely:\n{raw}")
