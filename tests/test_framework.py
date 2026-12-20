import pytest

from tenantprobe.engine import run_suite
from tenantprobe.policy import Policy
from tenantprobe.sample_app import VULNERABILITIES, build_app
from tenantprobe.scenarios import generate_cases

POLICY = Policy.load()
CASES = generate_cases()


def test_secure_variant_has_no_findings():
    assert run_suite(CASES, frozenset(), "secure", POLICY).findings() == []


@pytest.mark.parametrize("fault", sorted(VULNERABILITIES))
def test_each_seeded_fault_is_detected_on_its_operation(fault):
    run = run_suite(CASES, frozenset({fault}), fault, POLICY)
    ops = {f.op_id for f in run.findings()}
    assert ops & set(VULNERABILITIES[fault][1]), f"{fault} not detected"
    # no finding outside the affected operations (no false positives)
    assert ops <= set(VULNERABILITIES[fault][1])


def test_write_then_deny_is_caught_by_state_not_status():
    run = run_suite(CASES, frozenset({"V09_write_then_deny"}), "v09", POLICY)
    f = [x for x in run.findings() if x.status == 403]
    assert f and all("persistent state changed" in " ".join(x.evidence) for x in f)


def test_runs_are_reproducible():
    a = run_suite(CASES, frozenset({"V03_invoice_update_no_tenant"}), "v", POLICY).digest()
    b = run_suite(CASES, frozenset({"V03_invoice_update_no_tenant"}), "v", POLICY).digest()
    assert a == b


def test_unknown_fault_rejected():
    with pytest.raises(ValueError):
        build_app({"nope"})


def test_policy_oracle_rules():
    assert POLICY.decide("t1", "admin", "invoice", "update", "t1")
    assert not POLICY.decide("t1", "viewer", "invoice", "update", "t1")
    assert not POLICY.decide("t1", "admin", "invoice", "read", "t2")
