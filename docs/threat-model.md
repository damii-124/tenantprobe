# Threat model

Actor: an authenticated user with a valid account in one tenant. They try to read, change or delete another tenant's data by changing identifiers in paths, using nested routes, putting a foreign `tenant_id` in a body, or batching foreign ids.

In scope: missing tenant filters, inconsistent checks across methods, role boundaries, nested resources, list/batch leakage, writes that happen before authorization fails.

Out of scope: authentication cryptography, infrastructure, real services, privilege escalation outside the sample app, and any system without written authorization.
