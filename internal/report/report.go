package report

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"

	"github.com/01xRezasec/scarynet-pathfinder/internal/analyze"
)

func Text(result analyze.Result) string {
	var b strings.Builder
	fmt.Fprintf(
		&b,
		"ScaryNet PathFinder | %s\nNodes: %d | Relationships: %d | Candidate paths: %d\n",
		result.Engagement,
		result.Nodes,
		result.Relationships,
		len(result.Paths),
	)

	for i, path := range result.Paths {
		fmt.Fprintf(
			&b,
			"\n[%d] %s -> %s | priority %d/100 | confidence %d%%\n",
			i+1,
			label(result.NodeLabels, path.EntryPoint),
			label(result.NodeLabels, path.Objective),
			path.Score,
			path.Confidence,
		)
		fmt.Fprintf(&b, "  Route: %s\n", formatRoute(result.NodeLabels, path.Nodes))
		for j, step := range path.Steps {
			fmt.Fprintf(
				&b,
				"  %d. %s -[%s, %d%%]-> %s | evidence: %s\n",
				j+1,
				label(result.NodeLabels, step.From),
				step.Kind,
				step.Confidence,
				label(result.NodeLabels, step.To),
				strings.Join(step.Evidence, ", "),
			)
			if step.Notes != "" {
				fmt.Fprintf(&b, "     Notes: %s\n", step.Notes)
			}
		}
	}

	if len(result.Unreachable) > 0 {
		fmt.Fprintf(&b, "\nNo supplied relationship path to:\n")
		for _, id := range result.Unreachable {
			fmt.Fprintf(&b, "  - %s (%s)\n", label(result.NodeLabels, id), id)
		}
	}
	if result.Truncated {
		b.WriteString("\nWARNING: analysis bounds were reached; results may be incomplete.\n")
	}
	b.WriteString("\nPriority is a sorting aid, not a probability of compromise. Analysis uses supplied data only.\n")
	return b.String()
}

func HTML(result analyze.Result) ([]byte, error) {
	const page = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>ScaryNet PathFinder Report</title>
<style>
:root{color-scheme:dark}body{font:15px system-ui;background:#08090b;color:#e8e8ea;margin:3rem auto;max-width:1100px;padding:0 1.2rem}
h1{color:#e63946}.muted{color:#a1a1aa}.summary{display:flex;gap:1rem;flex-wrap:wrap}.metric,.path,.unreachable{border:1px solid #30323a;border-radius:10px;padding:1rem;margin:1rem 0}
.metric strong{display:block;font-size:1.35rem}.path h2{margin-top:0}.route{display:flex;gap:.45rem;flex-wrap:wrap;align-items:center}
.node{background:#17191f;border:1px solid #383b45;border-radius:6px;padding:.35rem .55rem}code{color:#ff8b93}
li{margin:.65rem 0}.warning{border-left:3px solid #e63946;padding:.6rem 1rem;background:#211316}
</style>
</head>
<body>
<h1>ScaryNet PathFinder</h1>
<p class="muted">{{.Engagement}} · Evidence-backed Red Team attack-path analysis</p>
<div class="summary">
<div class="metric"><strong>{{.Nodes}}</strong>Nodes</div>
<div class="metric"><strong>{{.Relationships}}</strong>Relationships</div>
<div class="metric"><strong>{{len .Paths}}</strong>Candidate paths</div>
</div>
{{if .Truncated}}<p class="warning">Analysis bounds were reached. Results may be incomplete; rerun with adjusted bounds.</p>{{end}}
{{range $index, $path := .Paths}}
<section class="path">
<h2>Path {{$index}}: {{index $.NodeLabels $path.EntryPoint}} → {{index $.NodeLabels $path.Objective}}</h2>
<p>Priority: <strong>{{$path.Score}}/100</strong> · Confidence: {{$path.Confidence}}%</p>
<div class="route">{{range $i, $node := $path.Nodes}}{{if $i}}<span class="muted">→</span>{{end}}<span class="node">{{index $.NodeLabels $node}}</span>{{end}}</div>
<ol>{{range $path.Steps}}
<li><code>{{index $.NodeLabels .From}}</code> — {{.Kind}} → <code>{{index $.NodeLabels .To}}</code> <span class="muted">({{.Confidence}}% edge confidence)</span><br>
Evidence: {{range $i, $ref := .Evidence}}{{if $i}}, {{end}}{{ $ref }}{{end}}
{{if .Notes}}<br><span class="muted">Notes: {{.Notes}}</span>{{end}}
</li>{{end}}</ol>
</section>
{{else}}<p>No candidate paths found in supplied data.</p>{{end}}
{{if .Unreachable}}<section class="unreachable"><h2>Objectives without a supplied path</h2><ul>{{range .Unreachable}}<li>{{index $.NodeLabels .}} (<code>{{.}}</code>)</li>{{end}}</ul></section>{{end}}
<p class="muted">Candidate paths are hypotheses based only on supplied relationships and evidence references. Validate every transition during the authorized engagement. Priority is not a probability of compromise.</p>
</body></html>`

	t, err := template.New("report").Parse(page)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, result); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func label(labels map[string]string, id string) string {
	if value, ok := labels[id]; ok {
		return value
	}
	return id
}

func formatRoute(labels map[string]string, nodes []string) string {
	parts := make([]string, 0, len(nodes))
	for _, id := range nodes {
		parts = append(parts, label(labels, id))
	}
	return strings.Join(parts, " -> ")
}
