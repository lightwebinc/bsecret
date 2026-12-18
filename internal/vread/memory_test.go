package vread

import (
	"path/filepath"
	"testing"

	"github.com/lightwebinc/borg/reader"

	"github.com/lightwebinc/bsecret/internal/secrec"
)

// FileMemory keeps what it is handed across a reopen, never lowers a
// group's gseq or epoch, never puts back a shorter walk, and never changes
// a final answer.
func TestFileMemoryKeepsAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.json")
	m, err := OpenFileMemory(path)
	if err != nil {
		t.Fatal(err)
	}
	var o [secrec.OriginLen]byte
	o[0] = 1
	var g [secrec.GroupIDLen]byte
	g[0] = 2
	long := reader.Held{Spine: [][32]byte{{1}}, Steps: [][32]byte{{2}, {3}}, Tip: [32]byte{3}}
	short := reader.Held{Spine: [][32]byte{{1}}, Steps: [][32]byte{{2}}, Tip: [32]byte{2}}
	if m.Hold("h", o, long) != nil || m.Hold("h", o, short) != nil {
		t.Fatal("hold")
	}
	if m.See("h", o, g, 5, 2) != nil || m.See("h", o, g, 3, 1) != nil {
		t.Fatal("see")
	}
	if m.SetFinal(o, [32]byte{9}, true) != nil || m.SetFinal(o, [32]byte{}, false) != nil {
		t.Fatal("final")
	}
	r, err := OpenFileMemory(path)
	if err != nil {
		t.Fatal(err)
	}
	h, ok := r.Held("h", o)
	if !ok || len(h.Steps) != 2 || h.Tip != long.Tip {
		t.Fatalf("held %+v %v", h, ok)
	}
	if gs, ep, ok := r.Seen("h", o, g); !ok || gs != 5 || ep != 2 {
		t.Fatalf("seen %d %d %v", gs, ep, ok)
	}
	if by, spent, ok := r.Final(o); !ok || !spent || by != [32]byte{9} {
		t.Fatalf("final %x %v %v", by[:1], spent, ok)
	}
}
