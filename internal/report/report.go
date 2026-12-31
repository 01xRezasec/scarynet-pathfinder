package report

import (
	"bytes"
	"fmt"
	"html/template"
	"sort"
	"strings"

	"github.com/01xRezasec/scarynet-pathfinder/internal/analyze"
	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
)

func Text(result analyze.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "ScaryNet PathFinder | %s\nNodes: %d | Relationships: %d | Candidate paths: %d\n",
		result.Engagement, result.Nodes, result.Relationships, len(result.Paths))
	for i, path := range result.Paths {
		fmt.Fprintf(&b, "\n[%d] %s -> %s | priority %d/100 | confidence %d%%\n",
			i+1, label(result.NodeLabels, path.EntryPoint), label(result.NodeLabels, path.Objective), path.Score, path.Confidence)
		fmt.Fprintf(&b, "  Route: %s\n", formatRoute(result.NodeLabels, path.Nodes))
		for j, step := range path.Steps {
			fmt.Fprintf(&b, "  %d. %s -[%s, %d%%]-> %s | evidence: %s\n",
				j+1, label(result.NodeLabels, step.From), step.Kind, step.Confidence,
				label(result.NodeLabels, step.To), strings.Join(step.Evidence, ", "))
			if step.Notes != "" {
				fmt.Fprintf(&b, "     Notes: %s\n", step.Notes)
			}
		}
	}
	if len(result.AlreadyReached) > 0 {
		b.WriteString("\nObjectives already at an entry point (no transition path required):\n")
		for _, id := range result.AlreadyReached {
			fmt.Fprintf(&b, "  - %s (%s)\n", label(result.NodeLabels, id), id)
		}
	}
	if len(result.Unreachable) > 0 {
		b.WriteString("\nNo supplied relationship path to:\n")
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

func HTML(doc model.Document, result analyze.Result) ([]byte, error) {
	const page = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ScaryNet PathFinder — Assessment Report</title>
<style>
:root{color-scheme:dark;--bg:#08090b;--panel:#111318;--line:#30333c;--muted:#a1a1aa;--red:#e63946;--text:#ececf0}
*{box-sizing:border-box}body{font:14px/1.55 Inter,system-ui,sans-serif;background:var(--bg);color:var(--text);margin:0}
main{max-width:1280px;margin:0 auto;padding:36px 22px 70px}header{border-bottom:1px solid var(--line);padding-bottom:24px;margin-bottom:26px}
h1{font-size:30px;margin:0;color:var(--red)}h2{font-size:19px;margin:0 0 16px}h3{font-size:15px;margin:18px 0 8px}
.muted,.sub{color:var(--muted)}.sub{margin:5px 0 0}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:12px;margin:22px 0}
.metric,.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:17px}.metric strong{display:block;font-size:25px}
section{margin:26px 0}.section-head{display:flex;justify-content:space-between;gap:12px;align-items:baseline;flex-wrap:wrap;margin-bottom:12px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;vertical-align:top;padding:10px 9px;border-bottom:1px solid var(--line)}th{color:#c8c9d0;font-weight:600;background:#171920}
td code,code{color:#ff9aa2;overflow-wrap:anywhere}.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:10px}
.tag{display:inline-block;border:1px solid #414550;border-radius:5px;padding:2px 7px;font-size:11px;color:#d4d4da}.tag.red{border-color:#7e3038;color:#ff9aa2}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}.kv{display:grid;grid-template-columns:125px 1fr;gap:6px 12px}.kv span:nth-child(odd){color:var(--muted)}
.path{border:1px solid var(--line);border-left:3px solid var(--red);border-radius:10px;padding:17px;margin:12px 0;background:var(--panel)}
.route{display:flex;flex-wrap:wrap;gap:7px;align-items:center;margin:12px 0}.node{background:#20232b;border:1px solid #424651;padding:5px 9px;border-radius:6px}
.notice{border:1px solid #714047;background:#211316;padding:13px 15px;border-radius:9px}.empty{padding:18px;border:1px dashed #454852;border-radius:9px;color:var(--muted)}
ul{padding-left:20px}li{margin:6px 0}.foot{color:var(--muted);font-size:12px;margin-top:34px;border-top:1px solid var(--line);padding-top:16px}
@media(max-width:600px){main{padding:22px 12px}.kv{grid-template-columns:1fr;gap:2px}.kv span:nth-child(even){margin-bottom:8px}}
</style></head><body><main>
<header><h1>ScaryNet PathFinder</h1><p class="sub">{{.Engagement.Name}}</p><p class="muted">Evidence-backed Red Team attack-path and exposure assessment · Generated from supplied collection data</p></header>
<div class="metrics">
<div class="metric"><strong>{{len .Assets}}</strong>Assets</div><div class="metric"><strong>{{len .Identities}}</strong>Identities</div>
<div class="metric"><strong>{{len .Relationships}}</strong>Relationships</div><div class="metric"><strong>{{len .Evidence}}</strong>Evidence records</div>
<div class="metric"><strong>{{len $.Result.Paths}}</strong>Candidate paths</div>
</div>
<section><div class="section-head"><h2>1. Assessment & collection context</h2><span class="tag">Collection provenance</span></div>
<div class="grid"><div class="panel"><h3>Engagement</h3><div class="kv"><span>Name</span><span>{{.Engagement.Name}}</span><span>Scope</span><span>{{or .Engagement.Scope "Not specified"}}</span><span>Entry points</span><span>{{range $i,$v := .EntryPoints}}{{if $i}}, {{end}}<code>{{$v}}</code>{{else}}None{{end}}</span><span>Objectives</span><span>{{range $i,$v := .Objectives}}{{if $i}}, {{end}}<code>{{$v}}</code>{{else}}None{{end}}</span></div></div>
<div class="panel"><h3>Collection</h3><div class="kv"><span>Collector</span><span>{{or .Collection.Collector "Imported engagement data"}}</span><span>Collected at</span><span>{{if .Collection.CollectedAt.IsZero}}Not supplied{{else}}{{.Collection.CollectedAt.UTC.Format "2006-01-02 15:04:05 UTC"}}{{end}}</span><span>Schema</span><span>{{.Version}}</span></div></div></div>
{{if .Collection.Limitations}}<h3>Collection limitations</h3><div class="notice"><ul>{{range .Collection.Limitations}}<li>{{.}}</li>{{end}}</ul></div>{{end}}
</section>
<section><div class="section-head"><h2>2. Asset inventory</h2><span class="muted">{{len .Assets}} normalized assets</span></div>
{{if .Assets}}<div class="table-wrap"><table><thead><tr><th>Asset</th><th>Type</th><th>Criticality</th><th>Provenance</th><th>Observed at</th><th>Notes</th></tr></thead><tbody>
{{range .Assets}}<tr><td><strong>{{.Name}}</strong><br><code>{{.ID}}</code></td><td>{{.Type}}</td><td>{{.Criticality}}/5</td><td>{{if .Provenance.Source}}{{.Provenance.Source}}{{else}}Not supplied{{end}}<br><span class="muted">{{.Provenance.Method}}</span></td><td>{{if .Provenance.ObservedAt.IsZero}}—{{else}}{{.Provenance.ObservedAt.UTC.Format "2006-01-02 15:04:05"}} UTC{{end}}</td><td>{{.Notes}}</td></tr>{{end}}
</tbody></table></div>{{else}}<div class="empty">No assets were supplied.</div>{{end}}
</section>
<section><div class="section-head"><h2>3. Evidence register</h2><span class="muted">{{len .Evidence}} records</span></div>
{{if .Evidence}}<div class="table-wrap"><table><thead><tr><th>Evidence ID</th><th>Kind</th><th>Subject</th><th>Source / collector</th><th>Observed at</th><th>Attributes</th></tr></thead><tbody>
{{range .Evidence}}<tr><td><code>{{.ID}}</code></td><td>{{.Kind}}</td><td><code>{{.Subject}}</code></td><td>{{.Source}}<br>{{.Collector}}</td><td>{{if .ObservedAt.IsZero}}—{{else}}{{.ObservedAt.UTC.Format "2006-01-02 15:04:05"}} UTC{{end}}</td><td>{{range $k,$v := .Attributes}}<div><span class="muted">{{$k}}:</span> {{$v}}</div>{{else}}—{{end}}</td></tr>{{end}}
</tbody></table></div>{{else}}<div class="empty">No evidence records were supplied.</div>{{end}}
</section>
<section><div class="section-head"><h2>4. Relationship map</h2><span class="muted">{{len .Relationships}} supplied relationships</span></div>
{{if .Relationships}}<div class="table-wrap"><table><thead><tr><th>From</th><th>Relationship</th><th>To</th><th>Class</th><th>Confidence</th><th>Evidence references</th><th>Notes</th></tr></thead><tbody>
{{range .Relationships}}<tr><td><code>{{index $.Labels .From}}</code><br><span class="muted">{{.From}}</span></td><td>{{.Kind}}</td><td><code>{{index $.Labels .To}}</code><br><span class="muted">{{.To}}</span></td><td>{{if .Structural}}<span class="tag">Structural</span>{{else if .PathEligible}}<span class="tag red">Access / transition</span>{{else}}<span class="tag">Observed / non-traversable</span>{{end}}</td><td>{{.Confidence}}%</td><td>{{range .Evidence}}<code>{{.}}</code><br>{{else}}—{{end}}</td><td>{{.Notes}}</td></tr>{{end}}
</tbody></table></div>{{else}}<div class="empty">No relationships were supplied.</div>{{end}}
</section>
<section><div class="section-head"><h2>5. Attack-path analysis</h2><span class="tag">{{len .Result.Paths}} candidate paths</span></div>
{{if .Result.Truncated}}<div class="notice">Analysis bounds were reached; results may be incomplete.</div>{{end}}
{{range $i,$p := .Result.Paths}}<article class="path"><h3>Candidate path {{$i | plusOne}}</h3><p>Priority <strong>{{$p.Score}}/100</strong> · Compound confidence {{$p.Confidence}}%</p><div class="route">{{range $j,$n := $p.Nodes}}{{if $j}}<span class="muted">→</span>{{end}}<span class="node">{{index $.Labels $n}}</span>{{end}}</div><ol>{{range $p.Steps}}<li><code>{{index $.Labels .From}}</code> — {{.Kind}} → <code>{{index $.Labels .To}}</code> · {{.Confidence}}%<br><span class="muted">Evidence: {{range .Evidence}}{{.}} {{else}}Not referenced{{end}} {{.Notes}}</span></li>{{end}}</ol></article>{{else}}<div class="empty">No candidate paths found in supplied data. This does not prove that no attack path exists; it means no qualifying access-transition chain was supplied to the analyzer.</div>{{end}}
{{if .Result.Unreachable}}<h3>Objectives without a supplied path</h3><ul>{{range .Result.Unreachable}}<li>{{index $.Labels .}} <code>{{.}}</code></li>{{end}}</ul>{{end}}
</section>
<section><div class="section-head"><h2>6. Interpretation & limitations</h2></div><div class="notice"><ul>
<li>Structural relationships describe topology or containment; they are not treated as access transitions.</li>
<li>Candidate paths are hypotheses derived only from supplied relationships and evidence references.</li>
<li>Missing paths indicate missing qualifying relationship data, not proof of safety.</li>
<li>Validate every transition within the explicitly authorized engagement scope.</li>
<li>Priority is a sorting aid, not a probability of compromise.</li>
</ul></div></section>
<footer class="foot">ScaryNet · Think. Build. Secure. · Reza Mahmoudi · scarynet3@gmail.com</footer>
</main></body></html>`
	funcs := template.FuncMap{
		"plusOne": func(v int) int {
			return v + 1
		},
	}
	t, err := template.New("report").Funcs(funcs).Parse(page)
	if err != nil {
		return nil, err
	}
	type view struct {
		model.Document
		Result analyze.Result
		Labels map[string]string
	}
	sort.SliceStable(doc.Evidence, func(i, j int) bool {
		return doc.Evidence[i].ID < doc.Evidence[j].ID
	})
	var b bytes.Buffer
	if err := t.Execute(&b, view{Document: doc, Result: result, Labels: result.NodeLabels}); err != nil {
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
