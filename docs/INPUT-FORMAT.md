# Input format (version 1)

PathFinder consumes exactly one JSON document. Unknown fields and trailing JSON documents are rejected.

## Graph elements

- `assets`: systems and other in-scope objects. `criticality` is 1–5.
- `identities`: human, service, or other identities.
- `evidence`: optional evidence records with unique IDs, source, collector, observation time, subject, and observed attributes.
- `relationships`: directed relationships with `from`, `to`, `kind`, `confidence` (1–100), and evidence references.
- `entry_points`: authorized assessment starting nodes.
- `objectives`: agreed assessment objectives.

Assets may include `provenance` fields: source, observation time, collector, and collection method. Relationships use explicit traversal classification. Set `structural: true` for topology/containment observations; set `path_eligible: true` only when the relationship represents an evidence-backed access transition suitable for candidate-path analysis. A relationship cannot be both. Relationships with neither flag remain visible as observations but are not traversed. Structural and non-traversable relationships remain in graph counts. `path_eligible` is opt-in; omission never creates an attack-path edge. Existing version-1 documents that relied on the old implicit traversal behavior must explicitly add `"path_eligible": true` only to verified access-transition relationships before analysis. Unclassified relationships remain in reports but are not traversed.

IDs must be unique across assets and identities. Relationship endpoints and entry/objective IDs must resolve to known nodes. Self-edges, duplicate relationships, duplicate entry points/objectives, and empty evidence references are rejected. When an evidence array is supplied, every relationship evidence reference must resolve to a record in that array.

## Local Linux discovery

`pathfinder discover --output inventory.json` records collection time, collector, hostname, OS/kernel metadata, network interfaces and addresses, local IPv4 routes, visible listening sockets, visible process names, and collection limitations.

List stable normalized asset IDs:

`pathfinder inventory-assets --input inventory.json`

Convert the inventory into an engagement graph:

`pathfinder import-inventory --input inventory.json --objective ASSET_ID --output engagement.json`

The importer creates host, interface, IP-address, route, listening-service, and process assets. Every asset receives provenance, and each observation is represented by an evidence record. Structural links describe facts such as host-to-interface or host-to-listener. They are not attack-path transitions and are not traversed by the analysis engine.

The local collector is read-only. It does not scan networks, query remote hosts, authenticate, collect credentials, or execute commands. Results may be incomplete due to permissions, namespaces, containers, or host configuration. An organization-wide inventory requires multiple authorized collectors and data sources. Windows/Active Directory, remote infrastructure, and cloud collectors are not included in this Linux collector.

## Confidence and priority

A candidate path is a chain of traversable, evidence-backed relationships connecting an entry point to an objective.

Path confidence is the compounded product of edge confidence values. For example, 90% and 80% produce 72%.

Priority is:

`objective criticality × 20 × path confidence ÷ 100`

This 0–100 score is a sorting aid, not a probability of compromise or exploitability rating. Identity objectives use baseline criticality 1 because identities do not currently have a separate criticality field.

## Analysis bounds

- `--max-paths`: maximum candidate paths retained per objective.
- `--max-depth`: maximum relationship transitions in a path.

If a bound is reached, the report marks analysis as potentially incomplete.

## Limitations

PathFinder does not infer vulnerabilities, validate credentials, or prove that a transition is exploitable. Evidence references should point to material collected during an authorized engagement. Validate each transition before drawing operational conclusions.
