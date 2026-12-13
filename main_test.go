package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuddy(t *testing.T) {
	z, e := parseBuddy(strings.NewReader("Node 0, zone Normal 4 2 1\n"), 2)
	if e != nil || z[0].FreePages != 12 || z[0].EligiblePages != 4 || *z[0].Fragmentation < 66 {
		t.Fatal(z, e)
	}
}
func TestEmptyZone(t *testing.T) {
	z, e := parseBuddy(strings.NewReader("Node 0, zone DMA 0 0\n"), 1)
	if e != nil || z[0].Fragmentation != nil {
		t.Fatal(z, e)
	}
}
func TestMalformed(t *testing.T) {
	if _, e := parseBuddy(strings.NewReader("Node 0, zone Normal bad\n"), 1); e == nil {
		t.Fatal("accepted malformed data")
	}
}
func TestSnapshot(t *testing.T) {
	p := filepath.Join(t.TempDir(), "snapshot.json")
	s := Snapshot{Version: version, PageSize: 4096, Zones: []Zone{{Name: "Normal"}}}
	if e := atomicJSON(p, s); e != nil {
		t.Fatal(e)
	}
	v, e := load(p)
	if e != nil || v.PageSize != 4096 {
		t.Fatal(v, e)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0600 {
		t.Fatal(st.Mode())
	}
}
