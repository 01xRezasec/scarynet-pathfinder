# Input format (version 1)

PathFinder consumes exactly one JSON document. Unknown fields and trailing JSON documents are rejected to catch malformed input and schema mistakes.

## Graph elements

- `assets`: systems and other in-scope assets. `criticality` is an integer from 1 (low) to 5 (critical).
- `identities`: human, service, or other identities represented as graph nodes.
- `relationships`: directed, evidence-backed transitions. Each requires `from`, `to`, `kind`, `confidence` (1–100), and at least one non-empty evidence reference.
- `entry_points`: node IDs that represent authorized assessment starting positions.
- `objectives`: node IDs representing agreed assessment objectives.

IDs must be unique across assets and identities. Relationship endpoints and entry/objective IDs must resolve to known nodes. Self-edges, duplicate relationships (same source, destination, and kind), duplicate entry points/objectives, and empty evidence references are rejected.

## Local Linux discovery

`pathfinder discover --output inventory.json` creates a separate inventory document. It records the collection timestamp, collector name, hostname, OS/kernel metadata, network interfaces and addresses, local route table, visible listening sockets, visible process names, and known limitations.

This inventory is intentionally distinct from the engagement graph input. A local observation is not automatically an access relationship and must not be treated as proof of reachability to another asset. Import/mapping into the graph will preserve source and observation metadata in a later workflow.

The collector is local-only and read-only. It does not scan networks, query remote hosts, authenticate, collect credentials, or execute commands. Results may be incomplete due to permissions, namespaces, containers, or host configuration. An organization-wide inventory requires multiple authorized collectors and data sources.

## Confidence and priority

A candidate path is a chain of supplied relationships connecting an entry point to an objective.

Path confidence is the compounded product of the edge confidence values. For example, two transitions with 90% and 80% confidence produce a path confidence of 72%.

Priority is calculated as:

`objective criticality × 20 × path confidence ÷ 100`

The resulting score ranges from 0 to 100 and is used to sort candidate paths. It is not a probability of compromise, exploitability rating, or claim that a path is operationally viable. Identity objectives use the baseline criticality of 1 because identities do not currently have a separate criticality field.

## Analysis bounds

- `--max-paths`: maximum candidate paths retained per objective.
- `--max-depth`: maximum number of relationship transitions in a path.

If a bound is reached, the report marks the analysis as potentially incomplete. Increase bounds only when the input graph and available resources justify it.

## Limitations

PathFinder does not infer vulnerabilities, validate credentials, or prove that a transition is exploitable. Evidence references should point to material collected during an authorized engagement. Validate each transition before drawing operational conclusions.
