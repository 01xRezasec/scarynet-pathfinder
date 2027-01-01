# Attack Path Validation Worksheet

Use one worksheet per proposed access transition. Complete it before marking an edge as path-eligible or including it in a report. This worksheet records analyst judgment; it does not replace engagement authorization, evidence handling procedures, or PathFinder's import validation.

## 1. Assessment context

| Field | Record |
|---|---|
| Engagement ID | |
| Rules-of-engagement / scope reference | |
| Assessor | |
| Review date (UTC) | |
| Approved validation window | |
| Relevant exclusions or restrictions | |

## 2. Proposed transition

| Field | Record |
|---|---|
| Source principal / asset (stable ID) | |
| Target resource (stable ID) | |
| Exact action / capability | |
| Classification | Candidate access transition / Validated outcome |
| Preconditions | |
| Policy and environmental conditions | |
| Required authentication / role activation | |
| Known blockers or dependencies | |

State the claim in one sentence:

> [Source identity] can perform [specific action] against [exact target] when [material conditions].

Avoid vague claims such as "has access", "is admin", or "can move laterally" without identifying the effective action and target.

## 3. Evidence register

Add one row per artifact. Keep sensitive source data in the approved evidence store; reference sanitized artifacts here.

| Evidence ID | Source / system | Evidence kind | Subject and target covered | Source timestamp (UTC) | Collected (UTC) | Artifact reference | SHA-256 |
|---|---|---|---|---|---|---|---|
| E-01 | | | | | | | |

For each artifact, record:
- Why this source is authoritative for the specific claim.
- Whether it directly supports the source, target, action, and conditions.
- Any missing fields, transformations, filtering, or collection limitations.
- Whether the digest was independently recomputed and matched.

A matching digest supports file-integrity checking only. It does not establish authenticity, completeness, truth, freshness, or correct interpretation.

## 4. Validation and review

| Gate | Result (Pass / Fail / Unknown / N/A) | Evidence reference and rationale |
|---|---|---|
| Authorization covers source, target, method, and time | | |
| Effective actor identity is established | | |
| Exact target is identified | | |
| Specific capability/action is established | | |
| Material conditions and preconditions are recorded | | |
| Evidence directly supports the stated claim | | |
| Source and collection timestamps are recorded | | |
| Freshness is adequate for the claim | | |
| Interpretation was checked using an authorized method | | |
| Independent review completed, if available | | |
| If solo-reviewed: self-review and limitations documented | | |

**Validation method:**  
**Validation result:**  
**Validation timestamp (UTC):**  
**Reviewer:**  
**Independent reviewer (if available):**  

Validation may consist of a documented review of authoritative records and effective policy. It does not require exercising the capability. Mark the outcome as "Validated outcome" only when the specific action was successfully demonstrated through a controlled, authorized test.

## 5. Uncertainty and confidence

| Dimension | Assessment |
|---|---|
| Source authority | |
| Evidence completeness | |
| Temporal relevance / freshness | |
| Condition coverage | |
| Conflicting evidence | |
| Unresolved assumptions | |
| Confidence value and rationale | |

Confidence describes confidence in the documented relationship, not exploit probability, probability of compromise, or business impact. Do not increase confidence by counting repeated copies of the same underlying source.

## 6. Decision

Choose exactly one:

- [ ] **Reject as access transition** — evidence is insufficient or the claim is outside scope. Keep only as an observation/correlation if useful.
- [ ] **Retain as unvalidated candidate** — evidence supports a narrowly stated capability, but material validation or freshness questions remain. Do not imply successful exercise.
- [ ] **Accept as candidate access transition** — all applicable gates pass and the capability is supported by reviewed evidence. Record conditions and limitations.
- [ ] **Record validated outcome** — the exact action was successfully demonstrated under controlled, authorized conditions.

**Decision rationale:**  
**Conditions that could invalidate this decision:**  
**Reassessment trigger / due date:**  

## 7. PathFinder representation

Complete only after the decision above. Check the current [relationship import format](RELATIONSHIP-EVIDENCE.md) and supported kind/evidence-kind pairings.

| Import field | Value |
|---|---|
| from | |
| to | |
| kind | |
| classification | access |
| confidence | |
| status | confirmed |
| validation_method | |
| reviewer | |
| source | |
| observed_at | |
| evidence_kind | |
| artifact | |
| sha256 | |
| notes | |

A successful import or `path_eligible: true` does not prove that every worksheet gate passed. Preserve this worksheet and its evidence references with the assessment record.

## 8. Reporting statement

Use one of the following and fill in the conditions:

- **Candidate:** "Reviewed evidence supports that [source] is permitted to perform [action] on [target] when [conditions]. This capability was not exercised during the assessment."
- **Validated:** "During the authorized assessment, [source] successfully performed [action] on [target] using [method] at [time]."
- **Unverified:** "The observed relationship between [source] and [target] remains unverified as an access transition and was excluded from candidate-path traversal."

Do not use "compromised", "exploitable", or "lateral movement succeeded" unless that exact claim is supported by an authorized demonstration.
