# ScaryNet PathFinder

**Red Team Attack Path & Exposure Analyzer**  
Think. Build. Secure.

ScaryNet PathFinder is an offline-first CLI for authorized Red Team engagements. It models an environment as an evidence-backed graph and identifies plausible routes from defined entry points to designated objectives.

## What it does

- Ingests a documented JSON environment model (assets, identities, access relationships, entry points and objectives).
- Builds directed attack-path graphs from explicit access and trust relationships.
- Enumerates bounded candidate paths and explains each transition.
- Scores paths transparently using reachability, relationship confidence and objective criticality.
- Produces machine-readable JSON and standalone HTML reports.
- Preserves source references and notes so findings can be reviewed and validated.

## What it does not do

PathFinder does not scan networks, exploit vulnerabilities, collect credentials, execute commands, or move through environments. It analyzes supplied data only. Use it only with information from systems you are authorized to assess.

## Quick start

```sh
go test ./...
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
- Read-only analysis with bounded path enumeration.

## Project

- **Author:** Reza Mahmoudi
- **Brand:** ScaryNet
- **Contact:** scarynet3@gmail.com
- **License:** MIT

