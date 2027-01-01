# Evidence-backed relationship import

PathFinder does not turn DNS, shared hosting, routing, common addresses, open listeners, or asset proximity into attack-path transitions. These observations may support correlation, but do not prove access or control.

## Build and import reviewed assertions

Create an evidence directory containing sanitized source artifacts such as identity-provider audit exports, IAM policy exports, application authorization reports, or controlled validation records. Do not include passwords, tokens, private keys, session cookies, or unnecessary personal data.

Create an assertion bundle:

```json
{
  "schema_version": "1",
  "assertions": [
    {
      "from": "edge-vpn",
      "to": "user-support",
      "kind": "authenticated-session",
      "classification": "access",
      "confidence": 95,
      "status": "confirmed",
      "validation_method": "Controlled test-account sign-in matched to identity-provider audit event",
      "reviewer": "assessor-1",
      "source": "Identity provider audit export",
      "observed_at": "2026-12-31T12:00:00Z",
      "evidence_kind": "identity-provider-audit",
      "artifact": "idp-audit.json",
      "sha256": "REPLACE_WITH_64_HEX_SHA256",
      "notes": "Sanitized test account; exact role and time window recorded."
    }
  ]
}
```

Compute the artifact digest and import into an existing graph:

```sh
sha256sum evidence/idp-audit.json
```

Copy the 64-character digest into the assertion record. Then run:

```sh
pathfinder import-relationships --input engagement.json --assertions assertions.json --evidence-dir ./evidence --output enriched-engagement.json
pathfinder analyze --input enriched-engagement.json --format html --output attack-path-report.html
```

The importer verifies the artifact SHA-256 digest, requires a supported relationship/evidence-kind pairing, confirmation status, reviewer, source, validation method, and observation timestamp. It stores only artifact path and digest metadata; artifact contents are not copied into the graph. Paths must remain inside the evidence directory and point to regular non-symlink files no larger than 10 MiB. The assertion bundle is strict JSON and limited to 1 MiB.

## Supported access transitions

| Relationship kind | Accepted evidence kinds |
|---|---|
| `authenticated-session` | `identity-provider-audit`, `access-validation` |
| `application-role` | `application-authorization-export`, `access-validation` |
| `service-execution-context` | `service-identity-audit`, `access-validation` |
| `database-connectivity` | `database-grant-export`, `access-validation` |
| `cloud-role-assumption` | `cloud-iam-policy-export`, `access-validation` |
| `directory-admin-right` | `directory-acl-export`, `access-validation` |
| `remote-admin-access` | `remote-access-policy-export`, `access-validation` |
| `network-policy-permits` | `network-policy-export`, `access-validation` |
| `delegated-administration` | `delegation-audit`, `access-validation` |

Only confirmed assertions in this allowlist become path-eligible. This is an explicit analyst attestation backed by a hash-verified file. PathFinder verifies file integrity and metadata, not the truth, completeness, freshness, or operational applicability of the evidence. The assessor remains responsible for that judgment.

## Correlation-only assertions

Classification `correlation` supports `shared-address`, `within-network-prefix`, `service-reference`, `same-principal`, `shared-hosting`, and `cloud-resource-reference`. These must use evidence kind `correlation-observation` and status `observed` or `reviewed`. They are always structural and never traversed.

PathFinder also derives a `shares-address` structural relationship when two observed hostnames resolve to the same IP address. Both DNS evidence records are attached. When an observed IP falls inside an explicitly approved CIDR seed, it also adds a `within-network-prefix` structural correlation backed by the address observation and scope record. Shared hosting or CIDR membership is not proof of common ownership, trust, or access.

## Evidence quality guidance

Prefer authoritative, time-bounded sources: identity-provider sign-in and role audit events; directory ACL/group exports; cloud IAM policy and role-trust exports; service-principal assignments; application authorization matrices; database grants; and controlled authorized validation records. Record the exact subject, target, effective permission, source timestamp, and relevant conditions. A policy statement alone may not prove a successful session; a successful session alone may not prove administrative rights. Keep claims as separate, narrowly scoped edges.

Never treat a DNS record, certificate name, ASN announcement, shared IP, open port, service banner, or mere network reachability as proof of an authenticated or privileged transition.
