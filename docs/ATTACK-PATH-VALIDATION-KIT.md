# Attack Path Validation Kit

This kit turns the [Attack Path Validation Standard](ATTACK-PATH-VALIDATION-STANDARD.md) into a repeatable assessment workflow.

## Use the kit

1. Read the [standard](ATTACK-PATH-VALIDATION-STANDARD.md) to understand the evidence and reporting requirements.
2. Complete one [validation worksheet](ATTACK-PATH-VALIDATION-WORKSHEET.md) for each proposed access transition.
3. Compare your reasoning with the [worked synthetic example](examples/attack-path-validation-example.md).
4. Only after review, represent supported assertions using the existing [relationship evidence import format](RELATIONSHIP-EVIDENCE.md).

## Decision model

| Decision | Meaning | Path treatment |
|---|---|---|
| Reject as access transition | Evidence does not establish a specific capability, or scope is insufficient | Keep as observation/correlation if useful; do not traverse |
| Unvalidated candidate | A narrowly stated capability is supported, but validation/freshness questions remain | Disclose limitations; do not claim successful exercise |
| Candidate access transition | Applicable review gates pass and evidence supports the specific capability and conditions | May be represented as a candidate transition |
| Validated outcome | The exact action was successfully demonstrated through a controlled, authorized test | Report only the demonstrated action and context |

## Important implementation boundary

The worksheet and standard require analyst review. They are not an automated guarantee. PathFinder's current schema/importer does not mechanically enforce every gate. A successful import or `path_eligible: true` must not be treated as proof that authorization, evidence quality, freshness, validation, or review requirements have all been met.

**Status:** Research draft. This kit is documentation guidance, not a formal external standard or a certification scheme.
