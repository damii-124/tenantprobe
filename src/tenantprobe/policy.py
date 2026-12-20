"""Policy model and oracle. Deliberately shares no code with the API under test."""
from __future__ import annotations

from dataclasses import dataclass
from importlib import resources
from pathlib import Path

import yaml


@dataclass(frozen=True)
class Rule:
    roles: frozenset[str]
    tenant_scoped: bool


class Policy:
    def __init__(self, data: dict):
        self.rules: dict[tuple[str, str], Rule] = {}
        for res, actions in data["resources"].items():
            for act, r in actions.items():
                self.rules[(res, act)] = Rule(frozenset(r["roles"]), bool(r["tenant_scoped"]))

    @classmethod
    def load(cls, path: str | Path | None = None) -> "Policy":
        text = Path(path).read_text() if path else resources.files("tenantprobe").joinpath("policy.yaml").read_text()
        return cls(yaml.safe_load(text))

    def decide(self, actor_tenant: str, actor_role: str, resource: str, action: str, resource_tenant: str) -> bool:
        """True when the policy says the request must be allowed."""
        rule = self.rules[(resource, action)]
        if actor_role not in rule.roles:
            return False
        if rule.tenant_scoped and actor_tenant != resource_tenant:
            return False
        return True

    def role_allowed(self, resource: str, action: str, role: str) -> bool:
        return role in self.rules[(resource, action)].roles
