"""Execution engine and state-aware oracle.

Every case runs on a freshly built and seeded app instance, so cases cannot
influence each other. The verdict combines HTTP status, response body and a
before/after database snapshot; status code alone is never trusted.
"""
from __future__ import annotations

import warnings

warnings.filterwarnings("ignore", message=".*httpx.*")

import json
import time
from dataclasses import asdict, dataclass, field

from fastapi.testclient import TestClient

from .fixtures import TENANTS, marker, seed, snapshot
from .policy import Policy
from .sample_app import build_app
from .scenarios import Case

DENY_STATUSES = {401, 403, 404}


@dataclass
class Observation:
    status: int
    body_text: str
    state_changed: bool
    changed_tables: list[str]
    leaked_markers: list[str]
    created_foreign_row: bool


@dataclass
class Result:
    case_id: str
    op_id: str
    actor: str
    target_tenant: str
    cross_tenant: bool
    expected_allow: bool
    status: int
    verdict: str  # ok | violation | over_denial
    evidence: list[str] = field(default_factory=list)
    request: dict = field(default_factory=dict)


def observe(case: Case, vulns: frozenset[str]) -> Observation:
    built = build_app(vulns)
    seed(built.session_factory)
    before = snapshot(built.session_factory)
    client = TestClient(built.app)
    r = client.request(case.method, case.path, json=case.body, headers={"Authorization": f"Bearer {case.actor.token}"})
    after = snapshot(built.session_factory)
    changed = [t for t in after if after[t] != before[t]]
    foreign = [t for t in TENANTS if t != case.actor.tenant]
    text = r.text
    leaked = [marker(t) for t in foreign if marker(t) in text]
    # a create that planted a row in another tenant
    created_foreign = any(
        row[1] != case.actor.tenant for row in set(after["projects"]) - set(before["projects"])
    )
    return Observation(r.status_code, text, bool(changed), changed, leaked, created_foreign)


EFFECT_SCOPED = {"create", "list", "bulk"}


def judge(case: Case, obs: Observation, policy: Policy) -> Result:
    """Compare observed behaviour with the policy.

    Direct-object operations (read/write/delete) must be denied when the policy
    says so. Collection-style operations (create/list/bulk) are judged by their
    effects: foreign data must never be returned and nothing may be created in
    another tenant, whatever the status code.
    """
    op = case.op
    evidence: list[str] = []
    verdict = "ok"

    if op.kind in EFFECT_SCOPED:
        role_ok = policy.role_allowed(op.resource, op.action, case.actor.role)
        expected_allow = role_ok
        if not role_ok and 200 <= obs.status < 300:
            evidence.append(f"role {case.actor.role} is not permitted but got {obs.status}")
        if obs.leaked_markers:
            evidence.append(f"response leaked {obs.leaked_markers}")
        if obs.created_foreign_row:
            evidence.append("a row was created in a tenant other than the caller's")
        if role_ok and not case.cross_tenant and obs.status in DENY_STATUSES:
            verdict = "over_denial"
            evidence.append(f"allowed operation was denied with {obs.status}")
    else:
        expected_allow = policy.decide(case.actor.tenant, case.actor.role, op.resource, op.action, case.target_tenant)
        if not expected_allow:
            if 200 <= obs.status < 300:
                evidence.append(f"denied operation returned {obs.status}")
            if obs.leaked_markers:
                evidence.append(f"response leaked {obs.leaked_markers}")
            if obs.state_changed:
                evidence.append(f"persistent state changed in {obs.changed_tables} (status {obs.status})")
        else:
            if obs.status in DENY_STATUSES:
                verdict = "over_denial"
                evidence.append(f"allowed operation was denied with {obs.status}")
            elif obs.leaked_markers:
                evidence.append(f"response leaked {obs.leaked_markers}")

    if evidence and verdict == "ok":
        verdict = "violation"
    return Result(
        case_id=case.case_id, op_id=op.op_id, actor=case.actor.user_id, target_tenant=case.target_tenant,
        cross_tenant=case.cross_tenant, expected_allow=expected_allow, status=obs.status, verdict=verdict,
        evidence=evidence,
        request={"method": case.method, "path": case.path, "body": case.body, "token": case.actor.token},
    )


@dataclass
class RunSummary:
    variant: str
    results: list[Result]
    requests: int
    seconds: float

    def findings(self) -> list[Result]:
        return [r for r in self.results if r.verdict == "violation"]

    def digest(self) -> str:
        """Stable fingerprint of outcomes (no timings) for the reproducibility check."""
        import hashlib

        payload = json.dumps([(r.case_id, r.status, r.verdict, r.evidence) for r in self.results], sort_keys=True)
        return hashlib.sha256(payload.encode()).hexdigest()[:16]


def run_suite(cases: list[Case], vulns: frozenset[str], variant: str, policy: Policy | None = None) -> RunSummary:
    policy = policy or Policy.load()
    t0 = time.perf_counter()
    results = [judge(c, observe(c, vulns), policy) for c in cases]
    return RunSummary(variant, results, len(results), time.perf_counter() - t0)


def result_to_dict(r: Result) -> dict:
    return asdict(r)
