# Limitations

- Single synthetic application written by the same author as the oracle and faults. Results do not estimate detection rates on real APIs.
- Only two tenants and one resource per type, so some multi-hop and ownership-within-tenant cases are not covered.
- Policy is tenant plus role. Owner-only and sharing rules are not modelled.
- SQLite in memory; PostgreSQL is not used.
- The status-only baseline is one simple design; stronger baselines (for example commercial scanners or OWASP ZAP rulesets) were not compared.
- No statistical uncertainty is reported: the benchmark is deterministic with no sampling.
- A literature review and novelty check are not done. Do not claim novelty from this repository.
