# Experiment protocol

1. Install pinned dependencies (`pip freeze` is recorded below by the release process).
2. Run `pytest -q`; all tests must pass.
3. Run `tenantprobe benchmark --out results` twice and compare `results/benchmark.json` (timings differ, outcomes must not).
4. Do not edit `policy.yaml` or the fault list after seeing results unless the change is recorded as a deviation.

Environment of the committed results: Python 3.11.9, macOS, FastAPI 0.168.3, SQLAlchemy 2.1.10, httpx 0.29.0.
