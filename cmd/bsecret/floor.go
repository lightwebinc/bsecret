package main

import (
	"encoding/hex"
	"fmt"

	"github.com/lightwebinc/borg/borgrec"
	"github.com/lightwebinc/borg/reader"

	"github.com/lightwebinc/bsecret/internal/state"
	"github.com/lightwebinc/bsecret/internal/vread"
)

// borgMemory is the home's record of what borg's reader has seen of each
// governor, as its reader.Memory (spec section 14, no going back): the walk
// last held, whose root steps a later walk must keep, and the highest gseq
// and epoch of each group. Without it a host set that withholds the record
// that removed a member answers a group in which that member still is one,
// every record of which verifies, and the vault looks settled under an
// epoch that has ended. What a read raises is saved with the home.
type borgMemory struct{ st *state.State }

var _ reader.Memory = borgMemory{}

// b is the state's borg memory, made on first use.
func (m borgMemory) b() *state.BorgMemory {
	if m.st.Borg == nil {
		m.st.Borg = &state.BorgMemory{}
	}
	return m.st.Borg
}

func ids(xs [][32]byte) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = hex.EncodeToString(x[:])
	}
	return out
}

func unids(xs []string) ([][32]byte, error) {
	out := make([][32]byte, len(xs))
	for i, x := range xs {
		b, err := hex.DecodeString(x)
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("the home's borg memory holds %q, not a txid", x)
		}
		copy(out[i][:], b)
	}
	return out, nil
}

func (m borgMemory) Held(hall string, origin [borgrec.OriginLen]byte) (reader.Held, bool) {
	o := hex.EncodeToString(origin[:])
	for _, x := range m.b().Held {
		if x.Hall != hall || x.Origin != o {
			continue
		}
		spine, err1 := unids(x.Spine)
		steps, err2 := unids(x.Steps)
		tip, err3 := unids([]string{x.Tip})
		if err1 != nil || err2 != nil || err3 != nil {
			// A memory that does not read holds nothing back: the walk is
			// taken afresh and held again.
			return reader.Held{}, false
		}
		return reader.Held{Spine: spine, Steps: steps, Tip: tip[0]}, true
	}
	return reader.Held{}, false
}

func (m borgMemory) Hold(hall string, origin [borgrec.OriginLen]byte, h reader.Held) error {
	if old, ok := m.Held(hall, origin); ok && reader.Extends(h, old) {
		return nil
	}
	o := hex.EncodeToString(origin[:])
	v := state.BorgHeld{Hall: hall, Origin: o, Spine: ids(h.Spine), Steps: ids(h.Steps), Tip: hex.EncodeToString(h.Tip[:])}
	for i, x := range m.b().Held {
		if x.Hall == hall && x.Origin == o {
			m.b().Held[i] = v
			return nil
		}
	}
	m.b().Held = append(m.b().Held, v)
	return nil
}

func (m borgMemory) Seen(hall string, origin [borgrec.OriginLen]byte, group [borgrec.GroupIDLen]byte) (gseq, epoch uint64, ok bool) {
	o, g := hex.EncodeToString(origin[:]), hex.EncodeToString(group[:])
	for _, x := range m.b().Seen {
		if x.Hall == hall && x.Origin == o && x.Group == g {
			return x.GSeq, x.Epoch, true
		}
	}
	return 0, 0, false
}

func (m borgMemory) See(hall string, origin [borgrec.OriginLen]byte, group [borgrec.GroupIDLen]byte, gseq, epoch uint64) error {
	o, g := hex.EncodeToString(origin[:]), hex.EncodeToString(group[:])
	for i := range m.b().Seen {
		x := &m.b().Seen[i]
		if x.Hall == hall && x.Origin == o && x.Group == g {
			x.GSeq, x.Epoch = max(x.GSeq, gseq), max(x.Epoch, epoch)
			return nil
		}
	}
	m.b().Seen = append(m.b().Seen, state.BorgSeen{Hall: hall, Origin: o, Group: g, GSeq: gseq, Epoch: epoch})
	return nil
}

func (m borgMemory) Final(op [borgrec.OriginLen]byte) (by [32]byte, spent, ok bool) {
	o := hex.EncodeToString(op[:])
	for _, x := range m.b().Final {
		if x.Outpoint != o {
			continue
		}
		if x.Spent {
			b, err := hex.DecodeString(x.By)
			if err != nil || len(b) != 32 {
				return by, false, false
			}
			copy(by[:], b)
		}
		return by, x.Spent, true
	}
	return by, false, false
}

func (m borgMemory) SetFinal(op [borgrec.OriginLen]byte, by [32]byte, spent bool) error {
	if _, _, ok := m.Final(op); ok {
		return nil
	}
	v := state.BorgFinal{Outpoint: hex.EncodeToString(op[:]), Spent: spent}
	if spent {
		v.By = hex.EncodeToString(by[:])
	}
	m.b().Final = append(m.b().Final, v)
	return nil
}

// hold gives the group reader this home's memory. st is the home's state:
// under the home's lock what is verified is saved; a state read without
// the lock still refuses an older answer.
func hold(gs *vread.Groups, st *state.State) {
	if gs != nil && st != nil {
		gs.Remember(borgMemory{st})
	}
}
