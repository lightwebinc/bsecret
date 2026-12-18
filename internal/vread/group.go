package vread

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/headers"
	"github.com/lightwebinc/bcommon/nodeapi"

	"github.com/lightwebinc/borg/borgrec"
	"github.com/lightwebinc/borg/enforce"
	"github.com/lightwebinc/borg/hostclient"
	"github.com/lightwebinc/borg/nodespend"
	"github.com/lightwebinc/borg/reader"

	"github.com/lightwebinc/bsecret/internal/secrec"
)

// Groups reads the vault's governor, the borg organization [hall, origin]
// whose group keys the vault (docs/spec.md section 3, key 20), through
// borg's version 2 reader: the hall's hosts over hostclient (two or more),
// a spend source and the home's own headers. One Reader is kept per hall,
// so what it remembers refuses an older answer for the life of the run;
// Memory keeps it across runs.
type Groups struct {
	// Bases are the hall's hosts (config key hall_hosts, or hosts).
	Bases []string
	// Options are hostclient's: the HTTP client and the fewest hosts.
	Options hostclient.Options
	// Spends and Headers are the reader's spend source and header chain.
	Spends  reader.Spends
	Headers reader.Headers
	// Memory keeps what the reader has seen; nil is in memory only.
	Memory reader.Memory
	// Now is the clock for grant expiry; nil is time.Now.
	Now func() time.Time

	mu      sync.Mutex
	readers map[string]*reader.Reader
}

// Remember makes m the memory of every reader made from now on, and
// drops the readers made before: a reader keeps the memory it was made
// with.
func (gs *Groups) Remember(m reader.Memory) {
	gs.mu.Lock()
	defer gs.mu.Unlock()
	gs.Memory, gs.readers = m, nil
}

// Reader is the reader of one hall.
func (gs *Groups) Reader(hall string) (*reader.Reader, error) {
	if gs == nil || len(gs.Bases) == 0 {
		return nil, errors.New("no overlay host configured for the group's hall (config key hall_hosts, or hosts)")
	}
	gs.mu.Lock()
	defer gs.mu.Unlock()
	if r, ok := gs.readers[hall]; ok {
		return r, nil
	}
	hosts, err := hostclient.Hosts(hall, gs.Bases, gs.Options)
	if err != nil {
		return nil, fmt.Errorf("the hosts of hall %s (config key hall_hosts): %w", hall, err)
	}
	r := &reader.Reader{Hosts: hosts, Spends: gs.Spends, Headers: gs.Headers, Memory: gs.Memory, Now: gs.Now}
	if gs.readers == nil {
		gs.readers = map[string]*reader.Reader{}
	}
	gs.readers[hall] = r
	return r, nil
}

// Group is the vault's group as borg's reader established it: the governor
// organization read through its canonical path against the reader's own
// headers, the group's line of records, and the epochs that line began.
// Everything here is borg's own code reading borg's own records
// (docs/spec.md section 16.1).
type Group struct {
	// Org is the governor as read; ID the group.
	Org *reader.Org
	ID  [secrec.GroupIDLen]byte
	// State is the group's line; Members its members after the tip,
	// ascending; Name the name its latest record gives.
	State   *borgrec.GroupState
	Members [][]byte
	Name    string
	// Epochs are the epochs the line began, ascending: each with its id,
	// the height of the governor's token that first committed the record
	// that began it (0 when that token is before a root step the read does
	// not walk), and whether that record removed anyone.
	Epochs []secrec.EpochEvent
}

// Faults name the hall's hosts whose answers did not verify. The read
// rests on what did.
func (g *Group) Faults() []error { return g.Org.Faults }

// ReadGroup establishes group of the governor [hall, origin] through borg's
// reader. The reader holds the governor to the walk it last accepted (spec
// section 14, no going back): hosts that answer an older path, or a group
// below the gseq or epoch seen, answer an older state in which a member
// since removed is still one, and are refused (rollback). A reorganization
// is the reader's to settle: it follows the chain its headers hold.
func ReadGroup(ctx context.Context, gs *Groups, hall string, origin [secrec.OriginLen]byte, group [secrec.GroupIDLen]byte) (*Group, error) {
	if origin == ([secrec.OriginLen]byte{}) {
		return nil, errors.New("the vault names no governor origin")
	}
	rd, err := gs.Reader(hall)
	if err != nil {
		return nil, err
	}
	o, err := rd.Read(ctx, hall, origin)
	if errors.Is(err, reader.ErrRollback) {
		return nil, &Failure{Label: LabelRollback, Err: fmt.Errorf("the hosts of hall %s answer the governor %s on a path that drops a root step this home verified: an older state, in which a member since removed may still be one; ask other hosts: %v", hall, OriginHex(origin), err)}
	}
	if err != nil {
		return nil, fmt.Errorf("the governor %s in hall %s: %w", OriginHex(origin), hall, err)
	}
	st, err := o.Group(ctx, group)
	if errors.Is(err, reader.ErrBehind) {
		return nil, &Failure{Label: LabelRollback, Err: fmt.Errorf("the hosts of hall %s answer group %s below what this home verified: an older state of the group, in which a member since removed may still be one; ask other hosts: %v", hall, GroupHex(group), err)}
	}
	if err != nil {
		return nil, fmt.Errorf("group %s of the governor %s: %w", GroupHex(group), OriginHex(origin), err)
	}
	g := &Group{Org: o, ID: group, State: st, Members: st.Members}
	if len(st.Line) > 0 {
		g.Name = st.Line[len(st.Line)-1].Record.Name
	}
	for _, r := range st.Line {
		rec := r.Record
		if !rec.BeginsEpoch() {
			continue
		}
		h, _ := o.Began(group, rec.Epoch)
		g.Epochs = append(g.Epochs, secrec.EpochEvent{Epoch: rec.Epoch, EpochID: rec.EpochID(), Height: h, Removed: len(rec.Remove) > 0})
	}
	sort.Slice(g.Epochs, func(i, j int) bool { return g.Epochs[i].Epoch < g.Epochs[j].Epoch })
	if len(g.Epochs) == 0 {
		return nil, errors.New("the group's line begins no epoch")
	}
	return g, nil
}

// Current is the group's latest epoch.
func (g *Group) Current() secrec.EpochEvent { return g.Epochs[len(g.Epochs)-1] }

// EpochAt is the epoch numbered e, when the group began it.
func (g *Group) EpochAt(e uint64) (secrec.EpochEvent, bool) {
	for _, x := range g.Epochs {
		if x.Epoch == e {
			return x, true
		}
	}
	return secrec.EpochEvent{}, false
}

// EpochsOf are the epochs key was a member in, by the group's own line,
// ascending.
func (g *Group) EpochsOf(key []byte) []uint64 {
	members := map[string]bool{}
	var out []uint64
	for _, r := range g.State.Line {
		rec := r.Record
		for _, k := range rec.Remove {
			delete(members, string(k))
		}
		for _, k := range rec.Add {
			members[string(k)] = true
		}
		if members[string(key)] && !slices.Contains(out, rec.Epoch) {
			out = append(out, rec.Epoch)
		}
	}
	return out
}

// Standing is a vault's state against its group (spec section 7.3).
type Standing struct {
	// Ahead: the vault names an epoch the group has not begun, or another
	// epoch id than the group's for that epoch. A reader takes nothing
	// from it.
	Ahead bool
	// Behind: the vault's epoch is before the group's latest.
	Behind bool
	// Stale is the latest token's stale count: above zero, the vault is in
	// debt.
	Stale uint64
	// Epoch is the vault's epoch and Group the group's latest.
	Epoch, Group uint64
}

// Settled reports a vault that owes nothing: its epoch is the group's
// latest and nothing in it is stale.
func (s Standing) Settled() bool { return !s.Ahead && !s.Behind && s.Stale == 0 }

func (s Standing) String() string {
	switch {
	case s.Ahead:
		return fmt.Sprintf("AHEAD: it names epoch %d, which the group's line did not begin under that id", s.Epoch)
	case s.Behind && s.Stale > 0:
		return fmt.Sprintf("BEHIND and IN DEBT: it acknowledges epoch %d, the group is at epoch %d, and %d secret(s) are still under an earlier epoch", s.Epoch, s.Group, s.Stale)
	case s.Behind:
		return fmt.Sprintf("BEHIND: it acknowledges epoch %d and the group is at epoch %d", s.Epoch, s.Group)
	case s.Stale > 0:
		return fmt.Sprintf("IN DEBT: %d secret(s) are still under an epoch before %d", s.Stale, s.Epoch)
	}
	return fmt.Sprintf("settled at epoch %d", s.Epoch)
}

// Stand is the standing of a vault token against the group.
func (g *Group) Stand(v *secrec.Vault) Standing {
	s := Standing{Epoch: v.Epoch, Group: g.Current().Epoch, Stale: v.Stale}
	if secrec.CheckGroupEpoch(g.Epochs, v.Epoch, v.EpochID) != nil {
		s.Ahead = true
		return s
	}
	s.Behind = v.Epoch < s.Group
	return s
}

// OpenEpoch opens the key of one epoch of the group for the key me, whose
// wallet is w, by borg's member checks (reader.Org.Open: a current wrap of
// the epoch to me, decrypted through the wallet, the key checked against
// the epoch's commitment), and returns the epoch's symmetric key, the
// input of the epoch wrap key (docs/spec.md section 6.3). The current
// epoch is open to its members; an earlier one only through a wrap of that
// epoch a current record names. A key that was not a member holds no wrap
// and opens nothing.
func OpenEpoch(ctx context.Context, w wallet.Interface, me []byte, g *Group, epoch uint64) ([32]byte, error) {
	if epoch > secrec.MaxEpoch {
		return [32]byte{}, fmt.Errorf("epoch %d is out of range", epoch)
	}
	op, err := g.Org.Open(ctx, w, me, g.ID, epoch)
	if errors.Is(err, reader.ErrNoWrap) && slices.Contains(g.EpochsOf(me), epoch) {
		// The group's own line says me was a member of the epoch. Its wrap
		// exists, so the hosts are what failed: nothing was opened and
		// found wrong, and it proves nothing about the record.
		return [32]byte{}, &NoWrapError{Epoch: epoch, Err: err, Faults: g.Faults()}
	}
	if err != nil {
		return [32]byte{}, fmt.Errorf("epoch %d: %w", epoch, err)
	}
	return borgrec.SymmetricKey(op.Key), nil
}

// HallFault words an answer of a hall host that did not verify: it is not
// used, and the read rests on what did.
func HallFault(err error) string {
	return fmt.Sprintf("hall host: REFUSED: what this host answered does not verify, so it is not used: %v", err)
}

// ErrNoWrap is the key of an epoch that a member of that epoch could not
// open because no host of the hall answered its wrap: an absence, which
// names nobody and proves nothing.
var ErrNoWrap = errors.New("vread: no host of the hall answers the wrap")

// NoWrapError is ErrNoWrap for one epoch: Err is borg's reader's word, and
// Faults the hall hosts' answers that did not verify.
type NoWrapError struct {
	Epoch  uint64
	Err    error
	Faults []error
}

func (e *NoWrapError) Error() string {
	msg := fmt.Sprintf("this key was a member of epoch %d by the group's own line, and no host of the hall answers a current wrap of that epoch's key to it (%v): that proves nothing about the record; ask other hosts of the hall (config key hall_hosts)", e.Epoch, e.Err)
	for _, f := range e.Faults {
		msg += fmt.Sprintf("; a hall host answered what does not verify: %v", f)
	}
	return msg
}

func (e *NoWrapError) Unwrap() error { return ErrNoWrap }

// WrapsMissing are the members of the group's current epoch that no
// current wrap names: a version keyed under a new epoch is published only
// after borg's wraps of the epoch's key are (spec section 8.3), or the
// members who remain could not open it.
func WrapsMissing(ctx context.Context, g *Group, epoch uint64) ([][]byte, error) {
	if cur := g.Current().Epoch; epoch != cur {
		return nil, fmt.Errorf("epoch %d is not the group's current epoch %d", epoch, cur)
	}
	return g.Org.Missing(ctx, g.ID)
}

// GroupFresh is a writer's evidence that the group is where the chain has
// it (spec section 7.1 rule 2): the governor read again, its tip the one g
// holds, its chain live and its tip's token output with no unmined spend.
func GroupFresh(ctx context.Context, gs *Groups, g *Group) error {
	rd, err := gs.Reader(g.Org.Hall)
	if err != nil {
		return err
	}
	o, err := rd.Read(ctx, g.Org.Hall, g.Org.Origin)
	if err != nil {
		return err
	}
	switch {
	case o.Status != borgrec.StatusLive:
		return fmt.Errorf("the governor's chain is %s", o.Status)
	case o.Pending:
		return errors.New("the governor's tip has an unmined spend: it is moving")
	case o.Walk.Tip != g.Org.Walk.Tip:
		return errors.New("the governor moved since the group was read")
	}
	return nil
}

// ReleasePermission is the permission a member's release of a secret's
// value asks the governor for (docs/spec.md section 8.5).
func ReleasePermission(name string) string { return "bsecret/release/" + name }

// Release asks the governor, by borg's strict enforce, whether me may have
// name's value released to it, and returns the verdict with its receipt
// signed by w: kept with the release, anyone checks it with
// borgrec.VerifyReceipt. Strict denies while the governor's chain is
// halted or its tip is moving. A verdict that is not an allow is no
// release.
func Release(ctx context.Context, gs *Groups, hall string, origin [secrec.OriginLen]byte, w wallet.Interface, me []byte, name string) (*enforce.Verdict, error) {
	rd, err := gs.Reader(hall)
	if err != nil {
		return nil, err
	}
	e := &enforce.Enforcer{Reader: rd, Hall: hall, Origin: origin, Strict: true, Wallet: w, Originator: "bsecret"}
	return e.Allow(ctx, me, ReleasePermission(name))
}

// GroupHex is a group identifier in lowercase hex.
func GroupHex(g [secrec.GroupIDLen]byte) string { return hex.EncodeToString(g[:]) }

// ParseGroup reads a group identifier from 32 lowercase hex digits.
func ParseGroup(s string) ([secrec.GroupIDLen]byte, error) {
	var g [secrec.GroupIDLen]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(g) || hex.EncodeToString(b) != s {
		return g, fmt.Errorf("%q is not a group identifier (32 lowercase hex digits)", s)
	}
	copy(g[:], b)
	return g, nil
}

// OriginHex is a governor origin in lowercase hex.
func OriginHex(o [secrec.OriginLen]byte) string { return hex.EncodeToString(o[:]) }

// ParseOrigin reads a governor origin from 72 lowercase hex digits.
func ParseOrigin(s string) ([secrec.OriginLen]byte, error) {
	var o [secrec.OriginLen]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(o) || hex.EncodeToString(b) != s {
		return o, fmt.Errorf("%q is not a governor origin (72 lowercase hex digits)", s)
	}
	copy(o[:], b)
	return o, nil
}

// HeaderChain is the reader's header chain over a header source.
type HeaderChain struct{ *headers.Client }

// HashAt is the hash of the block at height.
func (h HeaderChain) HashAt(ctx context.Context, height uint32) (chainhash.Hash, error) {
	hd, err := h.HeaderAt(ctx, height)
	if err != nil {
		return chainhash.Hash{}, err
	}
	return hd.Hash, nil
}

// Tip is the header source's best block.
func (h HeaderChain) Tip(ctx context.Context) (chainhash.Hash, uint32, error) {
	n, err := h.CurrentHeight(ctx)
	if err != nil {
		return chainhash.Hash{}, 0, err
	}
	hash, err := h.HashAt(ctx, n)
	return hash, n, err
}

// NodeSpends is the reader's spend source over a chain view: spends from
// its spend source, "unspent" as of tip, which is the same backend's best
// block when that backend is an asset server (nodespend.AssetTip), the
// header source's otherwise.
func NodeSpends(c *nodeapi.Sources, tip nodespend.Tip) reader.Spends {
	if a, ok := c.Spends.(*nodeapi.Asset); ok {
		tip = nodespend.AssetTip(a)
	}
	s := &nodespend.Source{Spends: c, Tip: tip, Proofs: c}
	if len(c.Tx) > 0 {
		s.Tx = c
	}
	return s
}

// GroupMembers are the keys a group of the governor [hall, origin] holds,
// lowercase hex, read through borg's reader as ReadGroup reads one group:
// the governor on its canonical path against the reader's own headers, no
// going back. A governor the hosts answer on an older path is a rollback
// Failure; a halted governor is a Failure too, so that its members are
// refused (fail closed). A group whose line does not read holds nobody.
func (gs *Groups) GroupMembers(ctx context.Context, hall string, origin [secrec.OriginLen]byte) (map[string]bool, error) {
	if origin == ([secrec.OriginLen]byte{}) {
		return nil, errors.New("the vault names no governor origin")
	}
	rd, err := gs.Reader(hall)
	if err != nil {
		return nil, err
	}
	o, err := rd.Read(ctx, hall, origin)
	if errors.Is(err, reader.ErrRollback) {
		return nil, &Failure{Label: LabelRollback, Err: fmt.Errorf("the hosts of hall %s answer the governor %s on a path that drops a root step this host verified: %v", hall, OriginHex(origin), err)}
	}
	if err != nil {
		return nil, fmt.Errorf("the governor %s in hall %s: %w", OriginHex(origin), hall, err)
	}
	if o.Status != borgrec.StatusLive {
		return nil, fmt.Errorf("the governor %s in hall %s is %s: its members are refused until it is live", OriginHex(origin), hall, o.Status)
	}
	ids, err := o.GroupIDs()
	if err != nil {
		return nil, fmt.Errorf("the groups of the governor %s: %w", OriginHex(origin), err)
	}
	out := map[string]bool{}
	for _, id := range ids {
		st, err := o.Group(ctx, id)
		if errors.Is(err, reader.ErrBehind) {
			return nil, &Failure{Label: LabelRollback, Err: fmt.Errorf("the hosts of hall %s answer group %s below what this host verified: %v", hall, GroupHex(id), err)}
		}
		if err != nil {
			continue
		}
		for _, k := range st.Members {
			out[hex.EncodeToString(k)] = true
		}
	}
	return out, nil
}
