# ScaryNet PathFinder

**Red Team Attack Path & Exposure Analyzer**  
Think. Build. Secure.

ScaryNet PathFinder is an offline-first CLI for authorized Red Team engagements. It collects a bounded local inventory on supported systems and models supplied environment data as an evidence-backed graph to identify plausible routes from defined entry points to designated objectives.

## Capabilities

- Perform read-only local Linux inventory collection (host, OS, interfaces, addresses, routes, listening sockets, and visible processes).
- Record collection time, collector identity, and explicit visibility limitations.
- Model infrastructure assets and human/service identities as graph nodes.
- Represent access, trust, and execution-context transitions as directed relationships.
- Require evidence references for every relationship.
- Enumerate bounded candidate paths from entry points to assessment objectives.
- Explain each route with node labels, transition types, confidence, evidence references, and notes.
- Prioritize paths using objective criticality and compounded relationship confidence.
- Export standalone HTML or machine-readable JSON reports.

## Local discovery

Run the Linux collector on a host you are authorized to assess:

```sh
go run ./cmd/pathfinder discover
go run ./cmd/pathfinder discover --output inventory.json
```

The collector reads local operating-system interfaces and procfs metadata. It does not probe other hosts, scan ports remotely, authenticate to services, execute shell commands, or attempt exploitation. Collection visibility depends on the current user's permissions, namespaces, and host configuration.

This first collector inventories only the machine on which it runs. It is not an organization-wide asset inventory. Remote Linux, Windows/Active Directory, network infrastructure, and cloud control planes require separate explicitly configured collectors and read-only access.

## Analysis model

Each relationship has a confidence value from 1–100. Path confidence is the compounded product of its relationship confidence values. Priority is calculated from objective criticality (1–5) and path confidence, producing a 0–100 sorting score.

Neither confidence nor priority represents a probability of compromise. PathFinder does not infer vulnerabilities or prove exploitability. Results are hypotheses to validate during an authorized engagement.

## What it does not do

PathFinder does not exploit vulnerabilities, collect credentials, execute remote commands, or move through environments. Network discovery is not part of the local Linux collector. Use it only within an explicitly authorized assessment scope.

## Quick start

```sh
go test ./...
go run ./cmd/pathfinder version
go run ./cmd/pathfinder discover --output inventory.json
go run ./cmd/pathfinder analyze --input examples/engagement.json --format text
go run ./cmd/pathfinder analyze --input examples/engagement.json --format json --output report.json
go run ./cmd/pathfinder analyze --input examples/engagement.json --format html --output report.html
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
- Deterministic analysis and explainable scoring.
- Offline operation; input data remains local.
- Read-only collection and analysis with bounded processing.

## Project

- **Author:** Reza Mahmoudi
- **Brand:** ScaryNet
- **Contact:** scarynet3@gmail.com
- **License:** MIT
