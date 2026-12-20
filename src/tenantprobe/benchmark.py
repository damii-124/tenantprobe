"""Benchmark: one secure control plus one variant per seeded fault.

Ground truth: a seeded fault lists the operation ids it affects. A detector
"detects" the fault when it reports at least one finding on an affected
operation. Findings on operations that no seeded fault in that variant affects
are false positives (secure control: every finding is a false positive).
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path

from .baselines import run_ordinary, run_status_only
from .engine import Result, run_suite
from .policy import Policy
from .sample_app import VULNERABILITIES
from .scenarios import OPERATIONS, generate_cases

DETECTORS = ["ordinary", "status_only", "tenantprobe"]


def variants() -> list[tuple[str, frozenset[str]]]:
    return [("secure", frozenset())] + [(vid, frozenset({vid})) for vid in VULNERABILITIES]


def run_detector(name: str, vulns: frozenset[str], variant: str, policy: Policy):
    cases = generate_cases()
    t0 = time.perf_counter()
    if name == "ordinary":
        res: list[Result] = run_ordinary(cases, vulns, policy)
    elif name == "status_only":
        res = run_status_only(cases, vulns, policy)
    else:
        res = run_suite(cases, vulns, variant, policy).results
    return res, time.perf_counter() - t0


@dataclass
class Score:
    detector: str
    seeded: int
    detected: int
    findings: int
    true_findings: int
    false_positives_secure: int
    secure_cases: int
    secure_cases_flagged: int
    requests: int
    seconds: float

    @property
    def recall(self):
        return self.detected / self.seeded

    @property
    def precision(self):
        return self.true_findings / self.findings if self.findings else None


def evaluate(policy: Policy | None = None) -> dict:
    policy = policy or Policy.load()
    per_variant: list[dict] = []
    scores: dict[str, Score] = {d: Score(d, 0, 0, 0, 0, 0, 0, 0, 0, 0.0) for d in DETECTORS}
    for variant, vulns in variants():
        affected = {op for v in vulns for op in VULNERABILITIES[v][1]}
        for d in DETECTORS:
            res, secs = run_detector(d, vulns, variant, policy)
            finds = [r for r in res if r.verdict == "violation"]
            sc = scores[d]
            sc.requests += len(res)
            sc.seconds += secs
            sc.findings += len(finds)
            sc.true_findings += sum(1 for f in finds if f.op_id in affected)
            if vulns:
                sc.seeded += 1
                if any(f.op_id in affected for f in finds):
                    sc.detected += 1
            else:
                sc.secure_cases += len(res)
                sc.secure_cases_flagged += len(finds)
                sc.false_positives_secure += len(finds)
            per_variant.append({
                "variant": variant, "detector": d, "findings": len(finds),
                "affected_ops": sorted(affected), "finding_ops": sorted({f.op_id for f in finds}),
                "detected": bool(vulns) and any(f.op_id in affected for f in finds),
            })
    # reproducibility: run the full framework twice on every variant
    repro = []
    for variant, vulns in variants():
        a = run_suite(generate_cases(), vulns, variant, policy).digest()
        b = run_suite(generate_cases(), vulns, variant, policy).digest()
        repro.append({"variant": variant, "run1": a, "run2": b, "identical": a == b})
    cases = generate_cases()
    total_ops = len(OPERATIONS)
    return {
        "n_variants": len(variants()), "n_seeded_faults": len(VULNERABILITIES), "cases_per_variant": len(cases),
        "operations": total_ops,
        "scores": {k: {**vars(s), "recall": s.recall, "precision": s.precision} for k, s in scores.items()},
        "per_variant": per_variant, "reproducibility": repro,
    }


def write_results(out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    data = evaluate()
    (out_dir / "benchmark.json").write_text(json.dumps(data, indent=2, sort_keys=True))
    return data
