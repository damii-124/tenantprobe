from __future__ import annotations

import argparse
import json
from pathlib import Path

from .benchmark import evaluate, write_results
from .engine import run_suite
from .policy import Policy
from .report import benchmark_markdown, findings_markdown
from .sample_app import VULNERABILITIES
from .scenarios import generate_cases


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="tenantprobe")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="test one sample-app variant")
    r.add_argument("--variant", default="secure", help="'secure' or a comma-separated list of fault ids")
    r.add_argument("--json", action="store_true")
    sub.add_parser("list-faults", help="print seeded faults")
    b = sub.add_parser("benchmark", help="run the full benchmark")
    b.add_argument("--out", default="results")
    a = ap.parse_args(argv)

    if a.cmd == "list-faults":
        for k, (d, ops) in VULNERABILITIES.items():
            print(f"{k}: {d} [{', '.join(ops)}]")
        return 0
    if a.cmd == "run":
        vulns = frozenset() if a.variant == "secure" else frozenset(a.variant.split(","))
        run = run_suite(generate_cases(), vulns, a.variant, Policy.load())
        if a.json:
            print(json.dumps([vars(f) for f in run.findings()], indent=2))
        else:
            print(findings_markdown(run))
        return 1 if run.findings() else 0
    if a.cmd == "benchmark":
        out = Path(a.out)
        data = write_results(out)
        (out / "benchmark.md").write_text(benchmark_markdown(data))
        print(benchmark_markdown(data))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
