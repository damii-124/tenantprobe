# Architecture

```
policy.yaml --> Policy (oracle) ---------------------------+
scenarios.py --> Case list --> engine.observe --> Observation --> engine.judge --> Result --> report
                                   |                 ^
                    fresh app + seed + DB snapshot before/after
```

1. `build_app(vulns)` creates a FastAPI app on an in-memory SQLite database. An empty fault set is the secure variant.
2. `seed()` inserts two tenants, three roles per tenant, and one project, document and invoice per tenant. IDs and tokens are deterministic. Each tenant's data carries a marker string (`SECRET-T1`), so a leak is detectable by string search.
3. `generate_cases()` emits one case per (operation, actor, target tenant): same-tenant allowed and role-denied cases, cross-tenant reads, writes and deletes, body tenant spoofing on create, a nested-route mismatch, and a batch request mixing own and foreign ids.
4. `observe()` runs each case on a freshly built app, snapshotting every table before and after.
5. `judge()` compares the observation with the policy. Direct-object operations must be denied when the policy says so. Collection operations (create, list, bulk) are judged by effect: no foreign data returned, no row planted in another tenant.

The target is in-process for determinism. The engine only needs "build app, seed, send request, snapshot DB", so another HTTP target can be added by replacing `observe()`.
