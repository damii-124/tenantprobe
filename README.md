# tenantprobe

Automated cross-tenant authorization testing for multi-tenant REST APIs, with a reproducible benchmark.

**Research question:** how effectively can systematic, state-aware cross-tenant tests detect tenant-isolation failures (BOLA/IDOR-style) compared with ordinary endpoint tests?

This is a research prototype. Everything runs locally against a deliberately vulnerable sample API with synthetic data. Never point it at a system you do not own or have written permission to test.

## What is in here

| Part | Where |
|---|---|
| Sample multi-tenant API (FastAPI + SQLAlchemy), secure plus 12 seeded faults | `src/tenantprobe/sample_app.py` |
| Deterministic fixtures (2 tenants, 3 roles each) | `fixtures.py` |
| Policy model and oracle, independent of the API code | `policy.yaml`, `policy.py` |
| Scenario generator (same-tenant, cross-tenant, body spoofing, nested route, bulk) | `scenarios.py` |
| Execution engine with DB-state verification | `engine.py` |
| Baselines (ordinary tests, status-code-only) | `baselines.py` |
| Benchmark, reporter, CLI | `benchmark.py`, `report.py`, `cli.py` |

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
tenantprobe list-faults
tenantprobe run --variant V09_write_then_deny      # one variant, human-readable findings
tenantprobe benchmark --out results                 # full benchmark, writes results/
```

## Measured results (this repo, one machine)

12 seeded faults, 13 variants including a secure control, 114 cases per variant.

| detector | faults detected | recall | findings | precision | findings on secure control |
|---|---|---|---|---|---|
| ordinary same-tenant tests | 0/12 | 0.00 | 0 | n/a | 0 |
| cross-tenant, status code only | 9/12 | 0.75 | 116 | 0.38 | 6 |
| tenantprobe (status + body + DB state) | 12/12 | 1.00 | 58 | 1.00 | 0 |

13/13 variants reproduced identical outcome digests across two runs. Raw output: `results/benchmark.json`, `results/benchmark.md`.

**Read these numbers carefully.** The faults and the oracle were written by the same author for a small synthetic app, so 12/12 shows the framework works on its benchmark, not that it will find the same share of faults in real systems. The status-only baseline is a deliberately naive design, and its false positives come from batch endpoints that correctly return 200 with filtered data. See `docs/limitations.md`.

## Docs

`docs/architecture.md`, `docs/threat-model.md`, `docs/methodology.md`, `docs/experiment-protocol.md`, `docs/limitations.md`.
