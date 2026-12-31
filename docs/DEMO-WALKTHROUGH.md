# Reproducible end-to-end demo

This walkthrough builds one candidate path from a synthetic remote-access entry point to a synthetic database objective. Every artifact is fabricated for this demo; it does not describe a real organization, identity, host, or permission.

## Requirements

- Go toolchain compatible with `go.mod`
- Run commands from the repository root
- No network access or external target is needed

## Run the demo

```sh
go test -race ./...
go run ./cmd/pathfinder import-relationships \
  --input examples/demo/engagement.json \
  --assertions examples/demo/assertions.json \
  --evidence-dir examples/demo/evidence \
  --output /tmp/pathfinder-demo-enriched.json

go run ./cmd/pathfinder analyze \
  --input /tmp/pathfinder-demo-enriched.json \
  --format text

go run ./cmd/pathfinder analyze \
  --input /tmp/pathfinder-demo-enriched.json \
  --format json \
  --output /tmp/pathfinder-demo-report.json

go run ./cmd/pathfinder analyze \
  --input /tmp/pathfinder-demo-enriched.json \
  --format html \
  --output /tmp/pathfinder-demo-report.html
```

Open `/tmp/pathfinder-demo-report.html` in a browser to inspect the report.

## Expected result

The analyzer should return exactly one candidate chain:

1. Remote Access Gateway → Support Operator (`authenticated-session`)
2. Support Operator → Internal Application (`application-role`)
3. Internal Application → Application Service Identity (`service-execution-context`)
4. Application Service Identity → Customer Database (`database-connectivity`)

The compound path confidence is approximately 65%. The objective criticality is 5/5, so the current priority score is approximately 65/100. Priority is a sorting aid, not a probability of compromise.

The report should include the asset inventory, relationship map, evidence register, candidate path, confidence, priority, and interpretation limits. Each relationship references a separate artifact whose SHA-256 is checked during import.

## What this demo proves — and does not prove

It proves that the CLI can import hash-verified assertion metadata, construct a graph, and produce text, JSON, and HTML reports from a complete synthetic relationship chain. It also exercises the separation between reviewed access transitions and structural correlations through the automated integration test.

It does **not** prove that the same permissions or path exist in any real environment. The sample evidence is synthetic, and the importer verifies file integrity and required review metadata—not the semantic truth or operational applicability of an artifact. Real engagements require current, authorized, independently reviewed source evidence.

## Cleanup

The demo writes generated files under `/tmp`; remove them when finished:

```sh
rm -f /tmp/pathfinder-demo-enriched.json /tmp/pathfinder-demo-report.json /tmp/pathfinder-demo-report.html
```
