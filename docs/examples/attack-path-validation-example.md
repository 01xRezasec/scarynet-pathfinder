# Worked Example: Separating Correlation from an Access Transition

**Data:** Entirely fictional and synthetic. No real organization, identity, infrastructure, or assessment evidence is represented.

## Scenario

An authorized assessment has three fictional assets:

- `vpn-gateway-01` — remote access gateway.
- `support-operator-07` — named support identity.
- `billing-app-01` — internal application.

The assessor also observes that `billing.example.test` and `status.example.test` resolve to the same documentation IP in a lab dataset.

The goal is to decide which observations can support access transitions. The example deliberately separates a policy grant from proof that an action was exercised.

## Evidence set

| ID | Synthetic evidence | What it supports | What it does not prove |
|---|---|---|---|
| E-01 | Sanitized identity-provider audit event for a controlled test identity | A sign-in event for that identity at the recorded time | Administrative rights in the application |
| E-02 | Application authorization export showing `support-operator-07` has `invoice.read` on `billing-app-01` under an active support role | A narrowly scoped application permission, subject to role activation and tenant conditions | That the identity actually read an invoice |
| E-03 | DNS observation showing two hostnames resolve to one IP | A shared-address correlation at collection time | Shared ownership, trust, authentication, or access |
| E-04 | Synthetic controlled test record showing the test identity read a designated test invoice in the approved test tenant | Successful performance of that exact read action in the stated test context | Broader access to other tenants, records, or actions |

## Decision A — application permission

**Claim:** `support-operator-07` is permitted to perform `invoice.read` on `billing-app-01` when the support role is active and the request is within the assigned test tenant.

- Actor: identified by the application authorization export.
- Target: exact application and test tenant are identified.
- Capability: `invoice.read`, not a vague "application access" label.
- Conditions: active support role and assigned tenant.
- Evidence: E-02, with source and collection timestamps and a recorded digest.
- Validation: assessor checks the export's source, scope, effective assignment, and conditions against the approved assessment scope.
- Outcome: **Candidate access transition**, not a validated outcome.

The permission can be represented as a candidate transition only if the authorization and review gates pass. The report must say that the permission was supported by reviewed policy evidence and was not exercised.

## Decision B — controlled demonstration

E-04 records a controlled, authorized read of one designated test invoice by the test identity.

- The exact action, identity, target record, tenant, method, and timestamp are recorded.
- The demonstration is limited to the test tenant and test record.
- Outcome: **Validated outcome for that exact read action and context**.

This does not justify claiming that the identity can read all invoices, access other tenants, modify records, or administer the application.

## Decision C — shared DNS address

E-03 shows that two hostnames resolve to one IP in the synthetic dataset.

- Actor: none established.
- Capability: none established.
- Target resource permission: none established.
- Outcome: **Correlation only**.

Do not create a path-eligible access edge from this observation. It may be retained as structural context with its timestamp and source.

## Example report excerpt

> The reviewed application authorization export supports that the support test identity is assigned the `invoice.read` action for the designated billing test tenant while the support role is active. This is a candidate access transition based on policy evidence; it is not, by itself, evidence that the action was exercised. A separate controlled test demonstrated a read of one designated test invoice in that tenant. No conclusion is made about other tenants, records, or application actions. The shared-address DNS observation is retained as correlation context only and is excluded from access-path traversal.

## What this example teaches

1. State one actor, one target, one action, and the material conditions.
2. Separate permission evidence from successful-execution evidence.
3. Scope a validated outcome to exactly what the authorized test demonstrated.
4. Keep DNS/shared-infrastructure observations structural unless separate evidence establishes a specific capability.
5. Never let a high confidence score or successful import substitute for evidence review.
