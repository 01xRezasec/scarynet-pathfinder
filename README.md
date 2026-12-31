# ScaryNet PathFinder

**Red Team Attack Path & Exposure Analyzer**  
Think. Build. Secure.

ScaryNet PathFinder is an offline-first CLI for authorized Red Team engagements. It models an environment as an evidence-backed graph and identifies plausible routes from defined entry points to designated objectives.

## Capabilities

- Model infrastructure assets and human/service identities as graph nodes.
- Represent access, trust, and execution-context transitions as directed relationships.
- Require evidence references for every relationship.
- Enumerate bounded candidate paths from entry points to assessment objectives.
- Explain each route with node labels, transition types, confidence, evidence references, and notes.
- Prioritize paths using objective criticality and compounded relationship confidence.
- Export standalone HTML or machine-readable JSON reports.

## Analysis model

Each relationship has a confidence value from 1–100. Path confidence is the compounded product of its relationship confidence values. Priority is calculated from objective criticality (1–5) and path confidence, producing a 0–100 sorting score.

Neither confidence nor priority represents a probability of compromise. PathFinder does not infer vulnerabilities or prove exploitability. Results are hypotheses to validate during an authorized engagement.

## What it does not do

PathFinder does not scan networks, exploit vulnerabilities, collect credentials, execute commands, or move through environments. It analyzes supplied data only. Use it only with information from systems you are authorized to assess.

## Quick start

Check the installed build:

```sh
pathfinder version
```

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
