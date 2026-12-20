# Benchmark results

12 seeded faults, 13 variants (one secure control), 114 generated cases per variant, 10 operations.

| detector | seeded faults detected | recall | findings | precision | secure-control findings | requests | seconds |
|---|---|---|---|---|---|---|---|
| ordinary | 0/12 | 0.00 | 0 | n/a | 0 | 780 | 8.1 |
| status_only | 9/12 | 0.75 | 116 | 0.38 | 6 | 1482 | 15.3 |
| tenantprobe | 12/12 | 1.00 | 58 | 1.00 | 0 | 1482 | 15.6 |

Reproducibility: 13/13 variants produced identical outcome digests across two runs.

Per-variant detail is in `benchmark.json`. Single machine, single run set; no confidence intervals.