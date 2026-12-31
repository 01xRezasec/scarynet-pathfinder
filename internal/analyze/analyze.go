package analyze

import (
	"fmt"
	"sort"

	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
)

type Options struct { MaxPaths, MaxDepth int }
type Node struct { ID, Name, Type string; Criticality int }
type Step struct { From, To, Kind string; Confidence int; Evidence []string; Notes string }
type Path struct { EntryPoint string; Objective string; Nodes []string; Steps []Step; Score int; Confidence int }
type Result struct { Engagement string; Paths []Path; Unreachable []string; Nodes int; Relationships int; Truncated bool }

func Run(d model.Document, o Options) (Result,error) {
	if o.MaxPaths < 1 || o.MaxDepth < 1 { return Result{},fmt.Errorf("invalid analysis bounds") }
	assets:=map[string]model.Asset{}; names:=map[string]string{}
	for _,a:=range d.Assets { assets[a.ID]=a; names[a.ID]=a.Name }
	for _,i:=range d.Identities { names[i.ID]=i.Name }
	adj:=map[string][]model.Relationship{}
	for _,r:=range d.Relationships { adj[r.From]=append(adj[r.From],r) }
	for k:=range adj { sort.Slice(adj[k],func(i,j int)bool{return adj[k][i].To<adj[k][j].To}) }
	res:=Result{Engagement:d.Engagement.Name,Nodes:len(names),Relationships:len(d.Relationships)}
	for _,goal:=range d.Objectives {
		before:=len(res.Paths)
		for _,entry:=range d.EntryPoints {
			visited:=map[string]bool{entry:true}
			var walk func(string,[]string,[]Step)
			walk=func(cur string, nodes []string, steps []Step) {
				if len(res.Paths)>=o.MaxPaths { res.Truncated=true; return }
				if cur==goal {
					conf:=100; for _,s:=range steps { conf=conf*s.Confidence/100 }
					crit:=1; if a,ok:=assets[goal]; ok {crit=a.Criticality}
					score:=crit*20 + conf*80/100
					res.Paths=append(res.Paths,Path{EntryPoint:entry,Objective:goal,Nodes:append([]string{},nodes...),Steps:append([]Step{},steps...),Score:score,Confidence:conf})
					return
				}
				if len(steps)>=o.MaxDepth { return }
				for _,edge:=range adj[cur] {
					if visited[edge.To] { continue }
					visited[edge.To]=true
					step:=Step{From:edge.From,To:edge.To,Kind:edge.Kind,Confidence:edge.Confidence,Evidence:append([]string{},edge.Evidence...),Notes:edge.Notes}
					walk(edge.To,append(nodes,edge.To),append(steps,step))
					delete(visited,edge.To)
				}
			}
			walk(entry,[]string{entry},nil)
		}
		if len(res.Paths)==before { res.Unreachable=append(res.Unreachable,goal) }
	}
	sort.SliceStable(res.Paths,func(i,j int)bool{ if res.Paths[i].Score==res.Paths[j].Score {return len(res.Paths[i].Steps)<len(res.Paths[j].Steps)}; return res.Paths[i].Score>res.Paths[j].Score })
	_ = names
	return res,nil
}
