# ScaryNet PathFinder

**Red Team Attack Path & Exposure Analyzer**  
Think. Build. Secure.

ScaryNet PathFinder is an offline-first CLI for authorized Red Team engagements. It collects bounded local inventory, preserves observation provenance, normalizes discovered objects into a graph, and analyzes evidence-backed access transitions. It deliberately separates structural correlations from traversable access relationships so candidate paths remain grounded in reviewed evidence.\n\n**Product overview:** [ScaryNet PathFinder — Product Overview](docs/PRODUCT-OVERVIEW.md) · **Website:** [PathFinder](https://01xrezasec.github.io/pathfinder.html) · **Release:** [v1.0.0 downloads](https://github.com/01xRezasec/scarynet-pathfinder/releases/tag/v1.0.0)

## Capabilities

- Read-only local Linux inventory: host, OS/kernel, interfaces, addresses, routes, listening sockets, and visible processes.
- Asset normalization with stable IDs, source, collector, method, and observation timestamp.
- Evidence records for observed host, interface, IP, route, listener, and process metadata.
- Structural, observational, and explicitly path-eligible access relationships kept separate.
- Evidence-backed graph input for infrastructure and human/service identities.
- Bounded candidate-path analysis with confidence, priority, evidence, and HTML/JSON/text reports.

## Local discovery and graph import

Run on a Linux host you are authorized to assess:

```sh
go run ./cmd/pathfinder discover --output inventory.json
go run ./cmd/pathfinder inventory-assets --input inventory.json
```

Choose an objective ID from the listed assets, then normalize the inventory:

```sh
go run ./cmd/pathfinder import-inventory --input inventory.json --objective 'listener/tcp/0.0.0.0/443' --output engagement.json
go run ./cmd/pathfinder analyze --input engagement.json --format html --output inventory-report.html
```

Replace the example objective with an ID actually present in your inventory. The import command uses the local host as the entry point and the selected discovered asset as the objective.

The generated graph retains structural relationships such as host-to-interface, interface-to-IP, and host-to-listener. These are marked as structural and are deliberately excluded from attack-path traversal. They describe inventory topology, not proof of access or a viable attack transition. Therefore, the first inventory-only analysis may correctly report no candidate attack path until evidence-backed access relationships are added.

## Collection boundaries

The Linux collector reads local operating-system interfaces and procfs metadata. It does not probe other hosts, scan remote ports, authenticate to services, execute shell commands, or attempt exploitation. Visibility depends on permissions, namespaces, and host configuration.

This collector inventories only the machine on which it runs. It is not an organization-wide inventory. Windows/Active Directory, network infrastructure, remote hosts, and cloud control planes need their own explicitly configured read-only collectors or trusted data imports. No single seed can guarantee discovery of every organizational asset.

## Analysis model

Each traversable relationship has confidence from 1–100 and at least one evidence reference. Path confidence is the compounded product of edge confidence values. Priority is a sorting score derived from objective criticality and path confidence; neither is a probability of compromise.

Only relationships explicitly marked `path_eligible: true` can be traversed as candidate attack-path edges. Structural and unclassified observational relationships remain visible in graph statistics but are never traversed. PathFinder does not infer vulnerabilities or prove exploitability. Validate every transition during the authorized engagement.

## Seed-based organization discovery

Discovery can start from a domain, subdomain, IP address, CIDR, ASN, URL, or organization label. Normalize mixed inputs and check them against an explicit engagement scope:

```sh
pathfinder seed-normalize --input examples/seeds.example.txt --scope examples/seed-scope.example.json --output normalized-seeds.json
```

This first stage classifies and scope-checks seeds only; it does not make network requests. An organization name alone never authorizes discovery. Only explicitly approved domains, IPs, CIDRs, and ASNs are eligible for future passive collection. See [Seed-based discovery input](docs/SEED-DISCOVERY.md).


### Approved-domain service observations

For each explicitly approved domain, collect one bounded DNS, TLS, and HTTP observation:

```sh
pathfinder observe-domain --input seeds.txt --scope scope.json --output domain-observation.json
```

For a domain seed, this performs DNS resolution, one TLS handshake to TCP/443, and one HTTP HEAD request to the root path. For an HTTPS URL seed, DNS/TLS observations are scoped to its approved hostname and the HTTP HEAD request is sent to the exact normalized URL path and query. URL fragments are discarded, user information and non-default ports are rejected, and redirects are not followed. Multiple distinct URL paths are retained as separate observations. It does not enumerate subdomains, scan ports, or assess application vulnerabilities. Certificate and hosting relationships are evidence of service configuration, not proof of asset ownership or an attack path.

### Import approved-domain observations into an engagement graph

The observation collector writes a standalone DNS/TLS/HTTP JSON document. To make those observations available in graph reports, import them into an existing, valid engagement graph that already contains the approved hostname as an asset with ID `hostname/example.com` and type `hostname`:

```sh
pathfinder observe-domain --input seeds.txt --scope scope.json --output domain-observation.json
pathfinder import-observations --input engagement.json --observations domain-observation.json --output enriched-engagement.json
pathfinder analyze --input enriched-engagement.json --format html --output domain-observation-report.html
```

The input graph must pass normal graph validation, including valid evidence references on its existing relationships. The import adds observed DNS addresses as external IP assets and records DNS, TLS, and HTTP evidence. DNS resolution is represented only by `structural: true` relationships with `path_eligible: false`; TLS and HTTP observations are evidence records, not access transitions. Existing graph relationships are preserved.

An observed address, certificate name, issuer, or hosting provider does not prove that the address or infrastructure is owned or controlled by the engagement organization. Review ownership and authorization independently before treating correlated infrastructure as an in-scope target. The importer does not enumerate additional hosts or create attack paths.

### Passive network discovery

For explicitly approved network seeds, collect public registration and routing context:

```sh
pathfinder network-discover --input network-seeds.txt --scope scope.json --output network-inventory.json
```

The collector uses RDAP for IP/CIDR context and public announced-prefix data for approved ASNs. It never enumerates CIDR hosts or probes discovered networks. ASN-announced prefixes remain correlated candidates requiring separate ownership and scope review; they are not automatically authorized targets. Details: [Passive network discovery](docs/SEED-DISCOVERY.md). You can merge domain and network observations into one graph with `import-passive --network network-inventory.json`; ASN-announced prefixes remain external, structural review candidates and are never treated as authorized targets.

### Evidence-backed relationship import

Correlate shared-address observations without treating them as access, then add reviewed access transitions from hash-verified evidence artifacts:

```sh
pathfinder import-relationships --input engagement.json --assertions assertions.json --evidence-dir ./evidence --output enriched-engagement.json
pathfinder analyze --input enriched-engagement.json --format html --output attack-path-report.html
```

Only supported access/evidence combinations with confirmed status, reviewer, validation method, source, timestamp, and matching artifact SHA-256 become path-eligible. Correlation assertions remain structural. See [Evidence-backed relationship import](docs/RELATIONSHIP-EVIDENCE.md).

## Reproducible end-to-end demo

A complete synthetic scenario demonstrates how reviewed evidence becomes a four-transition candidate path from a remote access gateway to a database. It includes the graph, assertion bundle, four hash-verified evidence fixtures, and a walkthrough. No real organization or network is contacted.

Run it from the repository root:

```sh
go run ./cmd/pathfinder import-relationships \\
  --input examples/demo/engagement.json \\
  --assertions examples/demo/assertions.json \\
  --evidence-dir examples/demo/evidence \\
  --output /tmp/pathfinder-demo-enriched.json

go run ./cmd/pathfinder analyze --input /tmp/pathfinder-demo-enriched.json --format html --output /tmp/pathfinder-demo-report.html
```

Open `/tmp/pathfinder-demo-report.html`. Full instructions and interpretation limits: [Reproducible end-to-end demo](docs/DEMO-WALKTHROUGH.md).

## Quick start

```sh
go test ./...
go run ./cmd/pathfinder version
go run ./cmd/pathfinder discover --output inventory.json
go run ./cmd/pathfinder inventory-assets --input inventory.json
go run ./cmd/pathfinder analyze --input examples/engagement.json --format text
```

Build:

```sh
go build -o pathfinder ./cmd/pathfinder
```

## Input model

See [docs/INPUT-FORMAT.md](docs/INPUT-FORMAT.md) and [examples/engagement.json](examples/engagement.json).

## Design principles

- Red Team workflow first: entry point → access transition → objective.
- Evidence-backed relationships; no inferred exploit claims.
- Provenance on observations and explicit distinction between structural and traversable edges.
- Deterministic analysis and explainable scoring.
- Offline operation; input data remains local.
- Read-only collection and bounded processing.

## Project

- **Author:** Reza Mahmoudi
- **Brand:** ScaryNet
- **Contact:** scarynet3@gmail.com
- **License:** MIT
