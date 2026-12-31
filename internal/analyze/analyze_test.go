package analyze

import (
	"testing"

	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
)

func TestRunFindsEvidenceBackedPath(t *testing.T) {
	d:=model.Document{
		Engagement:model.Engagement{Name:"test"},
		Assets:[]model.Asset{{ID:"edge",Name:"Edge",Criticality:2},{ID:"db",Name:"DB",Criticality:5}},
		Relationships:[]model.Relationship{{From:"edge",To:"db",Kind:"documented-access",Confidence:90,Evidence:[]string{"EV-1"}}},
		EntryPoints:[]string{"edge"}, Objectives:[]string{"db"},
	}
	got,err:=Run(d,Options{MaxPaths:10,MaxDepth:5})
	if err!=nil {t.Fatal(err)}
	if len(got.Paths)!=1 {t.Fatalf("want 1 path, got %d",len(got.Paths))}
	if got.Paths[0].Confidence!=90 {t.Fatalf("want 90%% confidence, got %d",got.Paths[0].Confidence)}
	if got.Paths[0].Steps[0].Evidence[0]!="EV-1" {t.Fatal("evidence reference was not preserved")}
}
func TestRunReportsUnreachableObjective(t *testing.T) {
	d:=model.Document{Engagement:model.Engagement{Name:"test"},Assets:[]model.Asset{{ID:"a",Name:"A",Criticality:1},{ID:"b",Name:"B",Criticality:5}},EntryPoints:[]string{"a"},Objectives:[]string{"b"}}
	got,err:=Run(d,Options{MaxPaths:10,MaxDepth:5})
	if err!=nil {t.Fatal(err)}
	if len(got.Unreachable)!=1 || got.Unreachable[0]!="b" {t.Fatalf("unexpected unreachable objectives: %#v",got.Unreachable)}
}
func TestRunHonorsPathLimit(t *testing.T) {
	d:=model.Document{Engagement:model.Engagement{Name:"test"},Assets:[]model.Asset{{ID:"a",Name:"A",Criticality:1},{ID:"b",Name:"B",Criticality:5},{ID:"c",Name:"C",Criticality:5},{ID:"z",Name:"Z",Criticality:5}},Relationships:[]model.Relationship{{From:"a",To:"b",Kind:"access",Confidence:90,Evidence:[]string{"1"}},{From:"b",To:"z",Kind:"access",Confidence:90,Evidence:[]string{"2"}},{From:"a",To:"c",Kind:"access",Confidence:90,Evidence:[]string{"3"}},{From:"c",To:"z",Kind:"access",Confidence:90,Evidence:[]string{"4"}}},EntryPoints:[]string{"a"},Objectives:[]string{"z"}}
	got,err:=Run(d,Options{MaxPaths:1,MaxDepth:5})
	if err!=nil {t.Fatal(err)}
	if len(got.Paths)!=1 || !got.Truncated {t.Fatalf("limit not enforced: paths=%d truncated=%v",len(got.Paths),got.Truncated)}
}
