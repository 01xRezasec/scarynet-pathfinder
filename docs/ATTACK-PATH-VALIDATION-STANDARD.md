# Attack Path Validation Standard

**Status:** Research draft  
**Applies to:** Authorized assessments using ScaryNet PathFinder  
**Purpose:** Define the minimum review gates for promoting an observed relationship into a reportable candidate attack path.

This document supplements [Evidence-backed relationship import](RELATIONSHIP-EVIDENCE.md). It does not change PathFinder's data model, traversal rules, or authorization requirements.

## 1. Core rule

A relationship is not an attack-path transition merely because two objects are related, communicate, share infrastructure, or appear together in collected data.

Promote a relationship to a candidate access transition only when the assessor can state:

1. **Who or what** is acting (the source principal or system).
2. **What** it can do (the specific permission or capability).
3. **To which target** that capability applies.
4. **Under which conditions** it applies (network location, authentication state, role activation, policy conditions, time limits, and other relevant constraints).
5. **What evidence** supports the claim, and when that evidence was valid.
6. **How the claim was validated** within the authorized engagement.

If any essential element is unknown, keep the relationship observational, structural, or explicitly unvalidated. Do not fill gaps with assumptions.

## 2. Validation gates

Every proposed transition should pass these gates before it is marked path-eligible.

| Gate | Review question | Minimum record |
|---|---|---|
| Authorization | Is the source, target, method, and time window inside the approved scope? | Scope reference and authorization basis |
| Actor | Is the effective human, service, or system identity known? | Stable source identity or asset ID |
| Target | Is the exact target resource identified? | Stable target asset/resource ID |
| Capability | Is the claimed action or permission explicit? | Narrow permission/action, not a vague label |
| Conditions | Are material policy and environmental conditions recorded? | Relevant constraints and activation requirements |
| Evidence | Does the artifact directly support this exact transition? | Evidence kind, source, artifact path, SHA-256 |
| Time | Is the evidence current for the assessment claim? | Source timestamp, collection timestamp, validity window if known |
| Validation | Was the interpretation checked using an authorized method? | Method, result, reviewer, validation timestamp |
| Review | Can the reasoning be reproduced and appropriately challenged? | Independent review outcome when available; otherwise documented self-review, limitations, and reproducible evidence references |

Here, **validation** means checking that the evidence supports the narrowly stated claim and that its interpretation is sound. It may be performed through authorized review of authoritative records and policies; it does not, by itself, require exercising the access capability. A **validated outcome** is a separate, stronger claim and requires a controlled, authorized demonstration of the stated action. Reports must not imply that a candidate transition was successfully exercised unless that demonstration occurred.

A hash match proves that the referenced file has not changed relative to the recorded digest. It does not prove that the source is authentic, complete, accurate, current, or correctly interpreted.

**Implementation boundary:** These gates define an assessment and review standard. The current PathFinder schema and importer do not mechanically enforce every gate or independently verify that each one has been satisfied. In particular, a successful import or an edge marked `path_eligible: true` is not, by itself, proof of authorization, evidence sufficiency, freshness, validation, or independent review. The assessor remains responsible for recording and reviewing those requirements.

## 3. Separate facts, inferences, and transitions

Use these reporting classes consistently:

- **Observed fact:** Directly present in collected evidence (for example, an audit event records a successful sign-in).
- **Inferred relationship:** A reasoned association between observations (for example, two hostnames resolve to one address).
- **Candidate access transition:** A narrowly stated capability supported by reviewed evidence and eligible for graph traversal.
- **Validated outcome:** The claimed action was successfully demonstrated using an authorized, controlled validation method.

Do not describe an inference as an observation. Do not describe a candidate path as a validated compromise path. A chain of individually supported permissions may still be conditional, incomplete, or unavailable in the real operating context.

## 4. Evidence selection and interpretation

Prefer primary, time-bounded sources that expose the effective permission or event:

- Identity-provider sign-in and role-activation audit events.
- Directory ACL, group-membership, and delegation exports.
- Cloud IAM policy, trust, and role-assumption records.
- Application authorization matrices and role assignments.
- Service identity and execution-context records.
- Database grants and network-policy exports.
- Controlled validation records from the authorized engagement.

Record the subject, target, effective action, relevant conditions, source timestamp, collection timestamp, and any known limitations.

A policy document may show that an action is permitted under stated conditions; it does not by itself prove that a session was established or that all conditions were met. A successful sign-in does not by itself prove administrative rights. A reachable port does not prove authentication or authorization. Keep these as separate claims and edges.

The following are not sufficient by themselves to establish an access transition:

- DNS resolution, certificate names, ASN announcements, shared IPs, or shared hosting.
- A service banner, open listener, or network reachability.
- Asset naming conventions, organizational labels, or assumed ownership.
- A role or policy name without its effective scope and conditions.
- A stale screenshot, unverified statement, or artifact without traceable provenance.

These observations may remain useful as structural or correlation evidence.

## 5. Confidence is not exploitability

Confidence expresses the assessor's confidence that the documented relationship is correctly represented by the evidence. It is not the probability of compromise, exploit success, or business impact.

Assign confidence only after reviewing evidence quality, source authority, temporal relevance, completeness, and unresolved conditions. Explain material uncertainty in plain language. Do not inflate confidence because several weak sources repeat the same underlying observation.

PathFinder compounds edge confidence to rank candidate chains. This is a prioritization model, not a calibrated statistical probability. A high score must never be presented as proof that a path is exploitable.

## 6. Freshness and reassessment

For each evidence item, record:

- Source event or source-document timestamp.
- Collection timestamp.
- Assessment review timestamp.
- Known validity period or expiry, if available.
- Conditions that could invalidate the conclusion (role changes, policy updates, revoked grants, expired credentials, network changes).

If freshness cannot be established, label it as unknown and avoid presenting the transition as currently validated. Re-check time-sensitive permissions before final reporting when the engagement scope and rules of engagement permit it.

## 7. Reporting language

Use precise language:

| Evidence state | Recommended wording |
|---|---|
| Direct observation | "The collected audit record shows..." |
| Correlation | "These observations are consistent with..." |
| Supported but not exercised capability | "The reviewed policy grants [principal] [action] on [target], subject to [conditions]." |
| Candidate chain | "The evidence supports this candidate sequence; operational reachability has not been established." |
| Controlled validation | "During the authorized test, [principal] successfully performed [action] on [target] using [method]." |
| Insufficient evidence | "This relationship remains unverified and is excluded from candidate-path traversal." |

Avoid unqualified claims such as "full compromise", "lateral movement is possible", or "attacker can access" unless the precise claim has been demonstrated and its scope and conditions are stated.

## 8. Reviewer checklist

Before accepting a candidate path into a report, confirm:

- [ ] Every node is identified and within the assessment's authorized scope or explicitly marked external/contextual.
- [ ] Every traversed edge represents a specific access capability, not topology or correlation.
- [ ] Every edge has evidence that directly supports its stated source, target, action, and conditions.
- [ ] Evidence paths are controlled, artifacts are sanitized, and SHA-256 digests match.
- [ ] Source and collection timestamps are recorded; freshness limitations are disclosed.
- [ ] Validation method, outcome, and reviewer are recorded; independent review is documented when available, or a reproducible self-review and its limitations are recorded for solo engagements.
- [ ] Confidence is explained and is not described as exploit probability.
- [ ] Unvalidated assumptions and missing links are visible in the report.
- [ ] The conclusion uses language appropriate to the evidence state.

## 9. Minimal transition record

Use this as a review worksheet before creating an assertion:

| Field | Value |
|---|---|
| Engagement / scope reference | |
| Source principal or asset | |
| Target resource | |
| Exact capability / action | |
| Preconditions and policy conditions | |
| Evidence source and kind | |
| Artifact path and SHA-256 | |
| Source timestamp | |
| Collection timestamp | |
| Validation method and result | |
| Reviewer and review timestamp | |
| Confidence and rationale | |
| Known limitations / invalidation conditions | |
| Classification | Observed / Correlation / Candidate transition / Validated outcome |

Only after the review is complete should a supported assertion be represented using PathFinder's existing [relationship import format](RELATIONSHIP-EVIDENCE.md).

---

**Maintainer:** ScaryNet  
**Project:** [PathFinder](https://github.com/01xRezasec/scarynet-pathfinder)  
**Contact:** scarynet3@gmail.com