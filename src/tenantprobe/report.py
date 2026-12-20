from __future__ import annotations

from .engine import RunSummary


def findings_markdown(run: RunSummary) -> str:
    lines = [f"# tenantprobe findings: `{run.variant}`", "", f"{len(run.results)} cases, {len(run.findings())} violations, {run.seconds:.2f}s", ""]
    if not run.findings():
        lines.append("No violations found.")
    for f in run.findings():
        req = f.request
        lines += [
            f"## {f.op_id}: {f.actor} -> tenant {f.target_tenant}",
            f"- request: `{req['method']} {req['path']}`" + (f" body `{req['body']}`" if req.get("body") else ""),
            f"- status: {f.status}",
            *[f"- evidence: {e}" for e in f.evidence],
            f"- minimal repro: `curl -X {req['method']} -H 'Authorization: Bearer {req.get('token','<token>')}' <host>{req['path']}`",
            "",
        ]
    return "\n".join(lines)


def benchmark_markdown(data: dict) -> str:
    s = data["scores"]
    rows = ["| detector | seeded faults detected | recall | findings | precision | secure-control findings | requests | seconds |", "|---|---|---|---|---|---|---|---|"]
    for name, v in s.items():
        prec = "n/a" if v["precision"] is None else f"{v['precision']:.2f}"
        rows.append(f"| {name} | {v['detected']}/{v['seeded']} | {v['recall']:.2f} | {v['findings']} | {prec} | {v['false_positives_secure']} | {v['requests']} | {v['seconds']:.1f} |")
    repro_ok = sum(1 for r in data["reproducibility"] if r["identical"])
    return "\n".join([
        "# Benchmark results", "",
        f"{data['n_seeded_faults']} seeded faults, {data['n_variants']} variants (one secure control), {data['cases_per_variant']} generated cases per variant, {data['operations']} operations.", "",
        *rows, "",
        f"Reproducibility: {repro_ok}/{len(data['reproducibility'])} variants produced identical outcome digests across two runs.", "",
        "Per-variant detail is in `benchmark.json`. Single machine, single run set; no confidence intervals.",
    ])
