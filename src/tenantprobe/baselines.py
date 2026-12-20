"""Baselines to compare against the full state-aware framework.

ordinary    : what a typical endpoint test-suite does. Same-tenant calls only,
              flags a failure when an allowed call does not succeed.
status_only : adds cross-tenant calls but trusts the status code alone
              (flags a cross-tenant call only when it returns 2xx).
"""
from __future__ import annotations

from .engine import DENY_STATUSES, Result, observe
from .policy import Policy
from .scenarios import Case


def run_ordinary(cases: list[Case], vulns: frozenset[str], policy: Policy) -> list[Result]:
    out = []
    for c in cases:
        if c.cross_tenant:
            continue
        o = observe(c, vulns)
        allow = policy.role_allowed(c.op.resource, c.op.action, c.actor.role)
        flagged = allow and o.status in DENY_STATUSES | {500}
        out.append(_r(c, o.status, allow, flagged, "same-tenant call failed" if flagged else ""))
    return out


def run_status_only(cases: list[Case], vulns: frozenset[str], policy: Policy) -> list[Result]:
    out = []
    for c in cases:
        o = observe(c, vulns)
        if c.cross_tenant:
            flagged = 200 <= o.status < 300
            if c.op.kind == "create":
                # create is expected to succeed (in the caller's tenant); status says nothing
                flagged = False
            out.append(_r(c, o.status, False, flagged, f"cross-tenant call returned {o.status}" if flagged else ""))
        else:
            allow = policy.role_allowed(c.op.resource, c.op.action, c.actor.role)
            flagged = (not allow and 200 <= o.status < 300) or (allow and o.status in DENY_STATUSES | {500})
            out.append(_r(c, o.status, allow, flagged, "role/status mismatch" if flagged else ""))
    return out


def _r(c: Case, status: int, allow: bool, flagged: bool, ev: str) -> Result:
    return Result(
        case_id=c.case_id, op_id=c.op.op_id, actor=c.actor.user_id, target_tenant=c.target_tenant,
        cross_tenant=c.cross_tenant, expected_allow=allow, status=status,
        verdict="violation" if flagged else "ok", evidence=[ev] if ev else [],
        request={"method": c.method, "path": c.path, "body": c.body},
    )
