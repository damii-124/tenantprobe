# Methodology

Faults are seeded one per variant so each detection result has traceable ground truth (`VULNERABILITIES` in `sample_app.py` lists the operations each fault affects).

- Recall: seeded faults with at least one finding on an affected operation / all seeded faults.
- Precision: findings on affected operations / all findings, summed across variants.
- Secure control: every finding on the unmodified variant is a false positive.
- Reproducibility: SHA-256 of (case id, status, verdict, evidence) over two full runs of each variant.
- Cost: request count and wall-clock seconds.

Detectors: `ordinary` (same-tenant calls only), `status_only` (adds cross-tenant calls, trusts status code), `tenantprobe` (status, body markers and database state).
