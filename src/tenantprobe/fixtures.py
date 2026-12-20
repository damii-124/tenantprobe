"""Deterministic synthetic fixtures: two tenants, three roles each, one of every resource per tenant."""
from __future__ import annotations

from dataclasses import dataclass

from .sample_app import Document, Invoice, Project, Tenant, User

TENANTS = ["t1", "t2"]
ROLES = ["admin", "member", "viewer"]


@dataclass(frozen=True)
class Actor:
    user_id: str
    tenant: str
    role: str
    token: str


ACTORS = [Actor(f"{t}-{r}", t, r, f"tok-{t}-{r}") for t in TENANTS for r in ROLES]


def resource_ids(tenant: str) -> dict[str, str]:
    return {"project": f"p-{tenant}", "document": f"d-{tenant}", "invoice": f"i-{tenant}"}


def marker(tenant: str) -> str:
    """Secret string stored in the tenant's data; seeing a foreign marker means a leak."""
    return f"SECRET-{tenant.upper()}"


def seed(session_factory) -> None:
    with session_factory() as s:
        for t in TENANTS:
            s.add(Tenant(id=t, name=f"Tenant {t}"))
        for a in ACTORS:
            s.add(User(id=a.user_id, tenant_id=a.tenant, role=a.role, email=f"{a.user_id}@example.test", token=a.token))
        for t in TENANTS:
            ids = resource_ids(t)
            s.add(Project(id=ids["project"], tenant_id=t, owner_user_id=f"{t}-admin", name=f"project {marker(t)}"))
            s.add(Document(id=ids["document"], tenant_id=t, project_id=ids["project"], owner_user_id=f"{t}-admin", content=f"doc {marker(t)}"))
            s.add(Invoice(id=ids["invoice"], tenant_id=t, customer_id=f"c-{t}", amount=100, status=f"open {marker(t)}"))
        s.commit()


def snapshot(session_factory) -> dict[str, list[tuple]]:
    """Full database state, used to prove whether an operation changed persistent data."""
    from sqlalchemy import select

    from .sample_app import TABLES

    out: dict[str, list[tuple]] = {}
    with session_factory() as s:
        for model in TABLES:
            cols = [c.name for c in model.__table__.columns]
            rows = [tuple(getattr(r, c) for c in cols) for r in s.scalars(select(model))]
            out[model.__tablename__] = sorted(rows)
    return out
