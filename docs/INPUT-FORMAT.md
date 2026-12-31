# Input format (version 1)

PathFinder consumes one JSON document. Unknown fields are rejected to catch typos.

- `assets`: systems and other in-scope assets. `criticality` is an integer from 1 (low) to 5 (critical).
- `identities`: human, service, or other identities represented as graph nodes.
- `relationships`: directed, evidence-backed transitions. Each requires `from`, `to`, `kind`, `confidence` (1–100), and at least one evidence reference.
- `entry_points`: node IDs that represent the authorized assessment starting positions.
- `objectives`: node IDs representing agreed assessment objectives.

IDs must be unique across assets and identities. Relationship endpoints and entry/objective IDs must resolve to known nodes. Self-edges are rejected.

## Interpretation

A candidate path is a chain of supplied relationships connecting an entry point to an objective. Confidence is the product of edge confidence values, expressed as a percentage. The score combines objective criticality (1–5) and path confidence; it is a sorting aid, not a probability of compromise or exploitability rating.

PathFinder does not infer vulnerabilities or prove that a transition is exploitable. Evidence references should point to material collected during an authorized engagement.
