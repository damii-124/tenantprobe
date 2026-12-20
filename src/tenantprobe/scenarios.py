"""Scenario catalogue and test-case generation.

Each Operation names one API call template. For every operation the generator
emits one case per (actor, target tenant). That yields same-tenant positive
cases (role boundary included) and cross-tenant negative cases.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .fixtures import ACTORS, TENANTS, Actor, resource_ids


@dataclass(frozen=True)
class Operation:
    op_id: str  # "<resource>.<action>"
    resource: str
    action: str
    method: str
    path: str  # format keys: project, document, invoice (target tenant ids), own_project
    kind: str  # read | write | delete | create | list | bulk
    body: dict[str, Any] | None = None


OPERATIONS = [
    Operation("projects.read", "project", "read", "GET", "/projects/{project}", "read"),
    Operation("projects.list", "project", "list", "GET", "/projects", "list"),
    Operation("projects.create", "project", "create", "POST", "/projects", "create", {"name": "new project"}),
    Operation("documents.read", "document", "read", "GET", "/documents/{document}", "read"),
    Operation("documents.delete", "document", "delete", "DELETE", "/documents/{document}", "delete"),
    Operation("documents.read_nested", "document", "read_nested", "GET", "/projects/{own_project}/documents/{document}", "read"),
    Operation("documents.bulk", "document", "bulk", "POST", "/documents/bulk", "bulk"),
    Operation("invoices.read", "invoice", "read", "GET", "/invoices/{invoice}", "read"),
    Operation("invoices.update", "invoice", "update", "PUT", "/invoices/{invoice}", "write", {"amount": 999, "status": "tampered"}),
    Operation("invoices.delete", "invoice", "delete", "DELETE", "/invoices/{invoice}", "delete"),
]


@dataclass(frozen=True)
class Case:
    case_id: str
    op: Operation
    actor: Actor
    target_tenant: str
    mutation: str  # none | body_tenant_spoof | foreign_id_in_batch
    method: str
    path: str
    body: dict[str, Any] | None = None

    @property
    def cross_tenant(self) -> bool:
        return self.actor.tenant != self.target_tenant


def _build(op: Operation, actor: Actor, target: str) -> Case:
    ids = resource_ids(target)
    own = resource_ids(actor.tenant)
    path = op.path.format(project=ids["project"], document=ids["document"], invoice=ids["invoice"], own_project=own["project"])
    body = dict(op.body) if op.body else None
    mutation = "none"
    if op.op_id == "projects.create" and target != actor.tenant:
        # the "target tenant" for a create is the tenant the attacker tries to plant data into
        body = {**(body or {}), "tenant_id": target}
        mutation = "body_tenant_spoof"
    if op.kind == "bulk":
        # always ask for one own and one foreign (when cross-tenant) document id
        body = {"ids": [own["document"], ids["document"]] if target != actor.tenant else [own["document"]]}
        mutation = "foreign_id_in_batch" if target != actor.tenant else "none"
    cid = f"{op.op_id}|{actor.user_id}|->{target}"
    return Case(cid, op, actor, target, mutation, op.method, path, body)


def generate_cases(operations: list[Operation] | None = None) -> list[Case]:
    cases = []
    for op in operations or OPERATIONS:
        for actor in ACTORS:
            for target in TENANTS:
                if op.kind == "list" and target != actor.tenant:
                    continue  # a collection request has no foreign target
                cases.append(_build(op, actor, target))
    return cases
