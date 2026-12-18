package vread

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/lightwebinc/borg/reader"

	"github.com/lightwebinc/bsecret/internal/secrec"
)

// FileMemory is a reader.Memory kept in one JSON file, so that a process
// that restarts still refuses what it refused before: a walk older than
// the one it held (spec 7.3, "Descent"), a group below the gseq or epoch it
// saw, and a recovery anchor's final answer changed. Every change is
// written to a temporary file, synced and renamed over the file before the
// call returns.
type FileMemory struct {
	path string
	mu   sync.Mutex
	d    memFile
}

type memHeld struct {
	Hall   string   `json:"hall"`
	Origin string   `json:"origin"`
	Spine  []string `json:"spine"`
	Steps  []string `json:"steps"`
	Tip    string   `json:"tip"`
}

type memSeen struct {
	Hall   string `json:"hall"`
	Origin string `json:"origin"`
	Group  string `json:"group"`
	Gseq   uint64 `json:"gseq"`
	Epoch  uint64 `json:"epoch"`
}

type memFinal struct {
	Outpoint string `json:"outpoint"`
	By       string `json:"by,omitempty"`
	Spent    bool   `json:"spent"`
}

type memFile struct {
	Held  []memHeld  `json:"held"`
	Seen  []memSeen  `json:"seen"`
	Final []memFinal `json:"final"`
}

var _ reader.Memory = (*FileMemory)(nil)

// OpenFileMemory reads path, or starts empty when it does not exist. A file
// that does not read is an error: starting empty would forget what the
// reader must not take back.
func OpenFileMemory(path string) (*FileMemory, error) {
	m := &FileMemory{path: path}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &m.d); err != nil {
		return nil, fmt.Errorf("the borg reader memory %s does not read: %v", path, err)
	}
	return m, nil
}

func (m *FileMemory) save() error {
	b, err := json.Marshal(m.d)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(m.path), ".borg-memory-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), m.path)
}

func hexes(xs [][32]byte) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = hex.EncodeToString(x[:])
	}
	return out
}

func unhexes(xs []string) ([][32]byte, bool) {
	out := make([][32]byte, len(xs))
	for i, x := range xs {
		b, err := hex.DecodeString(x)
		if err != nil || len(b) != 32 {
			return nil, false
		}
		copy(out[i][:], b)
	}
	return out, true
}

func (m *FileMemory) heldAt(hall, o string) int {
	for i, h := range m.d.Held {
		if h.Hall == hall && h.Origin == o {
			return i
		}
	}
	return -1
}

func toHeld(x memHeld) (reader.Held, bool) {
	spine, ok1 := unhexes(x.Spine)
	steps, ok2 := unhexes(x.Steps)
	tip, ok3 := unhexes([]string{x.Tip})
	if !ok1 || !ok2 || !ok3 {
		return reader.Held{}, false
	}
	return reader.Held{Spine: spine, Steps: steps, Tip: tip[0]}, true
}

// Held implements reader.Memory.
func (m *FileMemory) Held(hall string, origin [secrec.OriginLen]byte) (reader.Held, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.heldAt(hall, hex.EncodeToString(origin[:]))
	if i < 0 {
		return reader.Held{}, false
	}
	return toHeld(m.d.Held[i])
}

// Hold implements reader.Memory: a held walk that extends h stays.
func (m *FileMemory) Hold(hall string, origin [secrec.OriginLen]byte, h reader.Held) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	o := hex.EncodeToString(origin[:])
	x := memHeld{Hall: hall, Origin: o, Spine: hexes(h.Spine), Steps: hexes(h.Steps), Tip: hex.EncodeToString(h.Tip[:])}
	i := m.heldAt(hall, o)
	if i >= 0 {
		if old, ok := toHeld(m.d.Held[i]); ok && reader.Extends(h, old) {
			return nil
		}
		m.d.Held[i] = x
	} else {
		m.d.Held = append(m.d.Held, x)
	}
	return m.save()
}

func (m *FileMemory) seenAt(hall, o, g string) int {
	for i, s := range m.d.Seen {
		if s.Hall == hall && s.Origin == o && s.Group == g {
			return i
		}
	}
	return -1
}

// Seen implements reader.Memory.
func (m *FileMemory) Seen(hall string, origin [secrec.OriginLen]byte, group [secrec.GroupIDLen]byte) (uint64, uint64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.seenAt(hall, hex.EncodeToString(origin[:]), hex.EncodeToString(group[:]))
	if i < 0 {
		return 0, 0, false
	}
	return m.d.Seen[i].Gseq, m.d.Seen[i].Epoch, true
}

// See implements reader.Memory: each is kept at the higher.
func (m *FileMemory) See(hall string, origin [secrec.OriginLen]byte, group [secrec.GroupIDLen]byte, gseq, epoch uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	o, g := hex.EncodeToString(origin[:]), hex.EncodeToString(group[:])
	i := m.seenAt(hall, o, g)
	if i < 0 {
		m.d.Seen = append(m.d.Seen, memSeen{Hall: hall, Origin: o, Group: g, Gseq: gseq, Epoch: epoch})
		return m.save()
	}
	s := &m.d.Seen[i]
	if gseq <= s.Gseq && epoch <= s.Epoch {
		return nil
	}
	s.Gseq, s.Epoch = max(s.Gseq, gseq), max(s.Epoch, epoch)
	return m.save()
}

// Final implements reader.Memory.
func (m *FileMemory) Final(o [secrec.OriginLen]byte) ([32]byte, bool, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := hex.EncodeToString(o[:])
	for _, f := range m.d.Final {
		if f.Outpoint == h {
			var by [32]byte
			if b, err := hex.DecodeString(f.By); err == nil && len(b) == 32 {
				copy(by[:], b)
			}
			return by, f.Spent, true
		}
	}
	return [32]byte{}, false, false
}

// SetFinal implements reader.Memory: a final answer is never changed.
func (m *FileMemory) SetFinal(o [secrec.OriginLen]byte, by [32]byte, spent bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := hex.EncodeToString(o[:])
	for _, f := range m.d.Final {
		if f.Outpoint == h {
			return nil
		}
	}
	f := memFinal{Outpoint: h, Spent: spent}
	if spent {
		f.By = hex.EncodeToString(by[:])
	}
	m.d.Final = append(m.d.Final, f)
	return m.save()
}
