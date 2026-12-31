package report

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"

	"github.com/01xRezasec/scarynet-pathfinder/internal/analyze"
)

func Text(r analyze.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b,"ScaryNet PathFinder | %s\nNodes: %d | Relationships: %d | Candidate paths: %d\n",r.Engagement,r.Nodes,r.Relationships,len(r.Paths))
	for i,p:=range r.Paths { fmt.Fprintf(&b,"\n[%d] %s -> %s | score %d/180 | confidence %d%%\n",i+1,p.EntryPoint,p.Objective,p.Score,p.Confidence); for j,s:=range p.Steps {fmt.Fprintf(&b,"  %d. %s -[%s, %d%%]-> %s | evidence: %s\n",j+1,s.From,s.Kind,s.Confidence,s.To,strings.Join(s.Evidence,", "))} }
	if len(r.Unreachable)>0 {fmt.Fprintf(&b,"\nNo supplied relationship path to: %s\n",strings.Join(r.Unreachable,", "))}
	if r.Truncated {b.WriteString("\nWARNING: path limit reached; results are incomplete.\n")}
	b.WriteString("\nAnalysis is limited to supplied data; validate all relationships during the engagement.\n")
	return b.String()
}
func HTML(r analyze.Result) ([]byte,error) {
	const page = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>PathFinder Report</title><style>body{font:15px system-ui;background:#08090b;color:#e8e8ea;margin:3rem auto;max-width:1000px;padding:0 1.2rem}h1{color:#e63946}.muted{color:#a1a1aa}.path{border:1px solid #30323a;border-radius:10px;padding:1rem;margin:1rem 0}code{color:#ff8b93}li{margin:.5rem 0}</style><h1>ScaryNet PathFinder</h1><p class="muted">{{.Engagement}} · {{.Nodes}} nodes · {{.Relationships}} relationships</p>{{range .Paths}}<section class="path"><h2>{{.EntryPoint}} → {{.Objective}}</h2><p>Score: {{.Score}} · Confidence: {{.Confidence}}%</p><ol>{{range .Steps}}<li><code>{{.From}}</code> — {{.Kind}} → <code>{{.To}}</code> <span class="muted">({{.Confidence}}%)</span><br>Evidence: {{range .Evidence}}{{.}} {{end}}</li>{{end}}</ol></section>{{else}}<p>No candidate paths found in supplied data.</p>{{end}}<p class="muted">Candidate paths are hypotheses based only on supplied evidence. Validate before drawing conclusions.</p></html>`
	t,err:=template.New("report").Parse(page); if err!=nil{return nil,err}
	var b bytes.Buffer; err=t.Execute(&b,r); return b.Bytes(),err
}
