package input

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadValidDocument(t *testing.T) {
	p:=filepath.Join(t.TempDir(),"input.json")
	data:=`{"version":"1","engagement":{"name":"test"},"assets":[{"id":"a","name":"A","type":"host","criticality":2}],"identities":[],"relationships":[],"entry_points":["a"],"objectives":["a"]}`
	if err:=os.WriteFile(p,[]byte(data),0600); err!=nil {t.Fatal(err)}
	if _,err:=Load(p); err!=nil {t.Fatalf("Load rejected valid input: %v",err)}
}
func TestLoadRejectsUnknownFields(t *testing.T) {
	p:=filepath.Join(t.TempDir(),"input.json")
	data:=`{"version":"1","unexpected":true,"engagement":{"name":"test"},"assets":[],"identities":[],"relationships":[],"entry_points":["x"],"objectives":["x"]}`
	if err:=os.WriteFile(p,[]byte(data),0600); err!=nil {t.Fatal(err)}
	if _,err:=Load(p); err==nil {t.Fatal("expected unknown field error")}
}
