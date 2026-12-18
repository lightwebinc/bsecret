package testhost

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/borg/borgrec"
	"github.com/lightwebinc/borg/borgtest"
	"github.com/lightwebinc/borg/hostclient"
	"github.com/lightwebinc/borg/reader"
)

// Borg is a vault's governor, a borg version 2 organization, in borg's own
// test world (borgtest), served by two hosts of its hall over HTTP
// (borgtest.HTTPHost), as bsecret reads it through hostclient. Groups are
// records in the organization's chain; every member is a key a test
// registered with Member, so its epoch wraps can be built.
type Borg struct {
	W    *borgtest.World
	O    *borgtest.Org
	A, B *borgtest.HTTPHost
	Hall string
	// Rewrite, when set for a host (0 is A, 1 is B), rewrites its answer
	// to a lookup: a hall host that withholds, floods or serves other
	// bytes. The hosts' URLs are fronts that apply it.
	Rewrite [2]func(q hostclient.Question, outs []BorgOutput) []BorgOutput
	fronts  [2]*httptest.Server
	rmu     sync.Mutex
	// wmu guards the world: a test's steps against readers that ask its
	// spends and headers from other goroutines.
	wmu sync.Mutex
	// NoWraps, when set, publishes a new epoch without its wraps: Wrap
	// publishes them later.
	NoWraps bool
	// At, when set, is the height the tests' own chain is at: the
	// governor's tokens are mined above it, so heights from both chains
	// read in one order.
	At func() uint32

	minted  bool
	parties map[string]borgtest.Party
	groups  map[string]*borgGroup
	release map[string][]borgrec.Entry
	wraps   [][32]byte
}

type borgGroup struct {
	id      [borgrec.GroupIDLen]byte
	name    string
	members [][]byte
	gseq    uint64
	epoch   uint64
	prev    [32]byte
	// epochSeqs are the gseqs of the records that began each epoch.
	epochSeqs []uint64
}

// signer is the device that signs the governor's steps.
var signer = borgtest.Devices[0]

// NewBorg makes a governor in hall borgtest.Hall, named by salt, and its two
// hosts. Close stops them.
func NewBorg(salt string) *Borg {
	w := borgtest.NewWorld()
	b := &Borg{W: w, O: borgtest.NewOrg(w, borgtest.Hall, borgtest.Root, salt), Hall: borgtest.Hall,
		parties: map[string]borgtest.Party{}, groups: map[string]*borgGroup{}, release: map[string][]borgrec.Entry{}}
	b.A, b.B = borgtest.NewHTTPHost(w), borgtest.NewHTTPHost(w)
	for i, h := range []*borgtest.HTTPHost{b.A, b.B} {
		b.fronts[i] = httptest.NewServer(b.front(i, h))
	}
	return b
}

// Close stops the hosts.
func (b *Borg) Close() {
	for _, f := range b.fronts {
		f.Close()
	}
	b.A.Close()
	b.B.Close()
}

// URLs are the hall's hosts, as a reader asks them.
func (b *Borg) URLs() []string { return []string{b.fronts[0].URL, b.fronts[1].URL} }

// BorgOutput is one output of a lookup answer.
type BorgOutput struct {
	Beef        []byte `json:"beef"`
	OutputIndex uint32 `json:"outputIndex"`
	Context     []byte `json:"context,omitempty"`
}

// SetRewrite sets host i's rewrite (nil: answer as the host does).
func (b *Borg) SetRewrite(i int, f func(q hostclient.Question, outs []BorgOutput) []BorgOutput) {
	b.rmu.Lock()
	defer b.rmu.Unlock()
	b.Rewrite[i] = f
}

// front serves host h, its output-list answers through Rewrite[i].
func (b *Borg) front(i int, host http.Handler) http.Handler {
	// The host answers from the world: it does so under the world's lock.
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.wmu.Lock()
		defer b.wmu.Unlock()
		host.ServeHTTP(w, r)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.rmu.Lock()
		f := b.Rewrite[i]
		b.rmu.Unlock()
		if f == nil || r.URL.Path != "/lookup" {
			h.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "body", http.StatusBadRequest)
			return
		}
		var q struct {
			Query hostclient.Question `json:"query"`
		}
		_ = json.Unmarshal(body, &q)
		r.Body = io.NopCloser(bytes.NewReader(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var a struct {
			Type    string       `json:"type"`
			Outputs []BorgOutput `json:"outputs"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &a) != nil || a.Type != "output-list" {
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
			return
		}
		outs := f(q.Query, a.Outputs)
		if outs == nil {
			outs = []BorgOutput{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "output-list", "outputs": outs})
	})
}

// IsWrap reports a carrier question for one of the wraps' carriers.
func (b *Borg) IsWrap(q hostclient.Question) bool {
	if q.Class != hostclient.ClassCarrier {
		return false
	}
	for _, c := range b.wraps {
		if q.Commitment == hex.EncodeToString(c[:]) {
			return true
		}
	}
	return false
}

// Origin is the governor's origin; OriginHex in hex.
func (b *Borg) Origin() [borgrec.OriginLen]byte { return b.O.Origin }

// OriginHex is the governor's origin in hex.
func (b *Borg) OriginHex() string { return hex.EncodeToString(b.O.Origin[:]) }

// Spends and Headers are the world's spend source and header chain, which
// the reader needs to verify the governor.
func (b *Borg) Spends() reader.Spends { return lockedSpends{b} }

// Headers is the world's header chain.
func (b *Borg) Headers() reader.Headers { return lockedHeaders{b} }

type lockedSpends struct{ b *Borg }

func (l lockedSpends) Spend(ctx context.Context, o [borgrec.OriginLen]byte) (reader.Spend, error) {
	l.b.wmu.Lock()
	defer l.b.wmu.Unlock()
	return l.b.W.Spends().Spend(ctx, o)
}

type lockedHeaders struct{ b *Borg }

func (l lockedHeaders) IsValidRootForHeight(ctx context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	l.b.wmu.Lock()
	defer l.b.wmu.Unlock()
	return l.b.W.Headers().IsValidRootForHeight(ctx, root, height)
}

func (l lockedHeaders) CurrentHeight(ctx context.Context) (uint32, error) {
	l.b.wmu.Lock()
	defer l.b.wmu.Unlock()
	return l.b.W.Headers().CurrentHeight(ctx)
}

func (l lockedHeaders) HashAt(ctx context.Context, height uint32) (chainhash.Hash, error) {
	l.b.wmu.Lock()
	defer l.b.wmu.Unlock()
	return l.b.W.Headers().HashAt(ctx, height)
}

// Member registers a key that may be made a member.
func (b *Borg) Member(name string, k *ec.PrivateKey) {
	p := borgtest.NewParty(name, k)
	b.parties[string(p.Pub())] = p
}

func (b *Borg) party(key []byte) (borgtest.Party, error) {
	p, ok := b.parties[string(key)]
	if !ok {
		return borgtest.Party{}, fmt.Errorf("testhost: key %x is not registered (Borg.Member)", key)
	}
	return p, nil
}

// step mines add and remove on the governor's chain, minting it first, and
// lets the hosts answer it.
func (b *Borg) step(add, remove []borgrec.Entry) {
	b.wmu.Lock()
	defer b.wmu.Unlock()
	if b.At != nil {
		if h := b.At() + 1; h > b.O.Height {
			b.O.Height = h
		}
	}
	if !b.minted {
		b.O.Mint(borgtest.Signers(borgtest.AllPerms, signer), add...)
		b.minted = true
	} else {
		b.O.Step(signer, add, remove)
	}
	b.sync()
}

// Sync lets both hosts answer everything the world holds.
func (b *Borg) Sync() {
	b.wmu.Lock()
	defer b.wmu.Unlock()
	b.sync()
}

func (b *Borg) sync() {
	b.A.Sync()
	b.B.Sync()
}

func sortKeys(a [][]byte) [][]byte {
	out := append([][]byte(nil), a...)
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i], out[j]) < 0 })
	return out
}

// record publishes the group's next record: add and remove members, and a
// new epoch when begin is set, its key wrapped to every member after it,
// the wraps named in the record. It returns the record's entry.
func (b *Borg) record(g *borgGroup, add, remove [][]byte, begin, wrap bool) (borgrec.Entry, error) {
	before := g.members
	next := map[string][]byte{}
	for _, m := range before {
		next[string(m)] = m
	}
	for _, m := range remove {
		delete(next, string(m))
	}
	for _, m := range add {
		next[string(m)] = m
	}
	var members [][]byte
	for _, m := range next {
		members = append(members, m)
	}
	members = sortKeys(members)
	gseq, epoch, epochSeq := g.gseq+1, g.epoch, uint64(0)
	if g.prev == ([32]byte{}) {
		gseq = 0
	} else if begin {
		epoch++
	}
	if begin {
		epochSeq = gseq
	} else {
		epochSeq = b.epochSeq(g)
	}
	rec := b.O.GroupRecord(g.id, gseq, epoch, epochSeq, g.prev, before, add, remove)
	rec.Name = g.name
	if wrap {
		var ps []borgtest.Party
		for _, m := range members {
			p, err := b.party(m)
			if err != nil {
				return borgrec.Entry{}, err
			}
			ps = append(ps, p)
		}
		wr, err := borgtest.WrapTo(b.O, borgtest.Root, g.id, epoch, rec.Commitment, b.O.EpochKey(g.id, epoch), ps...)
		if err != nil {
			return borgrec.Entry{}, err
		}
		c := b.O.Wrap(borgtest.Root, wr)
		rec.Wraps = [][32]byte{c}
		b.wraps = append(b.wraps, c)
	}
	e, c := b.O.Group(borgtest.Root, rec)
	g.members, g.gseq, g.epoch, g.prev = members, gseq, epoch, c
	if begin {
		g.epochSeqs = append(g.epochSeqs, gseq)
	}
	return e, nil
}

func (b *Borg) epochSeq(g *borgGroup) uint64 { return g.epochSeqs[len(g.epochSeqs)-1] }

// CreateGroup creates a group of members (registered keys, compressed),
// grants each membership of the governor, and binds the release of every
// secret to the group (ReleaseRole). It returns the group's identifier,
// hex.
func (b *Borg) CreateGroup(name string, members ...[]byte) (string, error) {
	id := borgtest.GroupID(name + "/" + b.OriginHex())
	g := &borgGroup{id: id, name: name}
	e, err := b.record(g, members, nil, true, !b.NoWraps)
	if err != nil {
		return "", err
	}
	add := []borgrec.Entry{e}
	grants, err := b.grants(members)
	if err != nil {
		return "", err
	}
	add = append(add, grants...)
	gid := hex.EncodeToString(id[:])
	rel := []borgrec.Entry{
		b.O.Policy(borgtest.Root, borgrec.Policy{Kind: borgrec.KindDefinition, Role: ReleaseRole, Permissions: []string{"bsecret/release/*"}}),
		b.O.Policy(borgtest.Root, borgrec.Policy{Kind: borgrec.KindBinding, Role: ReleaseRole, To: id[:]}),
	}
	b.release[gid] = rel
	add = append(add, rel...)
	b.groups[gid] = g
	b.step(add, nil)
	return gid, nil
}

// ReleaseRole is the role CreateGroup defines: bsecret/release/* for the
// group's members.
const ReleaseRole = "secret-reader"

// Unbind drops the group's release binding and definition: its members
// hold no release any more.
func (b *Borg) Unbind(group string) error {
	rel, ok := b.release[group]
	if !ok {
		return errors.New("testhost: the group has no release binding")
	}
	delete(b.release, group)
	b.step(nil, rel)
	return nil
}

// ReleaseOnly defines a role holding release of the named values only and
// binds it to one key: a release of any other name is not held by it.
func (b *Borg) ReleaseOnly(role string, key []byte, names ...string) {
	perms := make([]string, len(names))
	for i, n := range names {
		perms[i] = "bsecret/release/" + n
	}
	b.step([]borgrec.Entry{
		b.O.Policy(borgtest.Root, borgrec.Policy{Kind: borgrec.KindDefinition, Role: role, Permissions: perms}),
		b.O.Policy(borgtest.Root, borgrec.Policy{Kind: borgrec.KindBinding, Role: role, To: key}),
	}, nil)
}

// PendingTip makes the spend source show the tip's token output spent by
// a transaction not yet mined: the governor's next state is not known.
func (b *Borg) PendingTip() {
	b.wmu.Lock()
	defer b.wmu.Unlock()
	b.W.Unmined(borgrec.Outpoint(b.O.Tip(), borgrec.VoutToken))
}

// Halt spends the tip's token output to something that is no token: the
// governor's chain ends.
func (b *Borg) Halt() {
	b.wmu.Lock()
	defer b.wmu.Unlock()
	b.O.Halt(signer)
	b.sync()
}

func (b *Borg) grants(keys [][]byte) ([]borgrec.Entry, error) {
	var out []borgrec.Entry
	for _, k := range keys {
		p, err := b.party(k)
		if err != nil {
			return nil, err
		}
		out = append(out, b.O.Grant(signer, p, borgrec.VerbMember, grantExpiry, false))
	}
	return out, nil
}

// Change publishes the group's next record: add and remove members; a
// removal, or rotate, begins a new epoch, its key wrapped to every member
// after it.
func (b *Borg) Change(group string, add, remove [][]byte, rotate bool) error {
	g, ok := b.groups[group]
	if !ok {
		return fmt.Errorf("testhost: no group %s", group)
	}
	begin := rotate || len(remove) > 0
	e, err := b.record(g, add, remove, begin, begin && !b.NoWraps)
	if err != nil {
		return err
	}
	es := []borgrec.Entry{e}
	grants, err := b.grants(add)
	if err != nil {
		return err
	}
	b.step(append(es, grants...), nil)
	return nil
}

// Wrap publishes the current epoch's wraps to every member, in a record
// of the epoch that names them: what NoWraps held back.
func (b *Borg) Wrap(group string) error {
	g, ok := b.groups[group]
	if !ok {
		return fmt.Errorf("testhost: no group %s", group)
	}
	e, err := b.record(g, nil, nil, false, true)
	if err != nil {
		return err
	}
	b.step([]borgrec.Entry{e}, nil)
	return nil
}

// Remove removes one member: a new epoch.
func (b *Borg) Remove(group string, member []byte) error {
	return b.Change(group, nil, [][]byte{member}, false)
}

// Add adds one member under a new epoch, its key wrapped to every
// member: a member added under the current epoch would hold no wrap of it.
func (b *Borg) Add(group string, member []byte) error {
	return b.Change(group, [][]byte{member}, nil, true)
}

// Rotate begins a new epoch with the same members.
func (b *Borg) Rotate(group string) error { return b.Change(group, nil, nil, true) }

// WithholdTip makes every hall host withhold the governor's latest step,
// as hosts that answer an older state would.
func (b *Borg) WithholdTip() {
	b.wmu.Lock()
	defer b.wmu.Unlock()
	b.W.Withhold(b.O.Tip())
	b.sync()
}

// WrapCarriers are the wraps' carriers, as published, oldest first: a
// test hides one (World.HideCarrier) to make hosts that withhold it.
func (b *Borg) WrapCarriers() [][32]byte { return append([][32]byte(nil), b.wraps...) }

// Epoch is a group's current epoch.
func (b *Borg) Epoch(group string) uint64 { return b.groups[group].epoch }

// grantExpiry is when the stand-in's membership grants end: far enough
// that no test outlives them.
const grantExpiry = "2099-01-01T00:00:00Z"
