import hashlib
import secrets

from django.conf import settings
from django.db import models
from django.db.models import Q


class Tenant(models.Model):
    """A customer organisation. Every piece of customer data hangs off one."""

    slug = models.SlugField(max_length=50, unique=True)
    name = models.CharField(max_length=200)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return self.slug


class TenantScopedQuerySet(models.QuerySet):
    """Use `Model.objects.for_tenant(t)` instead of filtering by hand.

    One helper means one place to get it right, and code review can look for
    any query on a tenant-owned model that doesn't start with it.
    """

    def for_tenant(self, tenant: Tenant) -> "TenantScopedQuerySet":
        if not isinstance(tenant, Tenant) or tenant.pk is None:
            raise ValueError("for_tenant() needs a saved Tenant")
        return self.filter(tenant=tenant)


class Role(models.TextChoices):
    ANALYST = "analyst"
    APPROVER = "approver"


class Membership(models.Model):
    """A person's role in one tenant. Roles never carry across tenants."""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="memberships",
                             db_index=False)  # covered by the (user, tenant) unique index
    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name="memberships")
    role = models.CharField(max_length=20, choices=Role.choices)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["user", "tenant"], name="one_membership_per_tenant"),
            models.CheckConstraint(condition=Q(role__in=Role.values), name="membership_role_valid"),
        ]

    def __str__(self) -> str:
        return f"{self.user} @ {self.tenant} ({self.role})"


class IngestToken(models.Model):
    """A credential a security tool uses to push alerts into one tenant.

    Only a SHA-256 hash is stored. The token is shown once, when created.
    The tenant comes from the token, never from the request body.
    """

    tenant = models.ForeignKey(Tenant, on_delete=models.CASCADE, related_name="ingest_tokens")
    name = models.CharField(max_length=100)
    prefix = models.CharField(max_length=20, help_text="First characters, safe to display")
    token_hash = models.CharField(max_length=64, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
    revoked_at = models.DateTimeField(null=True, blank=True)

    @staticmethod
    def hash(raw: str) -> str:
        return hashlib.sha256(raw.encode()).hexdigest()

    @classmethod
    def issue(cls, tenant: Tenant, name: str) -> tuple["IngestToken", str]:
        raw = "tw_ingest_" + secrets.token_urlsafe(32)
        return cls.objects.create(tenant=tenant, name=name, prefix=raw[:16], token_hash=cls.hash(raw)), raw

    def __str__(self) -> str:
        return f"{self.prefix}… ({self.tenant.slug}/{self.name})"
