package module

import (
	"context"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	bmodule "github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/termsroute"
	"github.com/lightwebinc/bsecret/internal/secrec"
)

// Private crypts (docs/host.md): a crypt this host serves only to the
// organizations BSECRET_PRIVATE names for it and to the members of their
// groups, every class through the terms route over BRC-104. The host's own
// /lookup refuses every question about such a crypt, and so does the route
// for an asker it cannot place.
//
// Who is a member is borg's, and in borg version 2 no host says it: a host
// answers bytes, and membership is what a reader folds from them against
// its own headers and spend source (borg docs/spec.md sections 9 and 10).
// So the gate reads each governor the organization's vaults in the crypt
// name, [hall, origin] (vault keys 7 and 20), through borg's reader over
// the hall's hosts (BSECRET_HALL_URL, two or more), the host's chain view
// (BSECRET_ASSET_URL or BSECRET_CHAIN) and its headers, and the asker is a member when a
// group of a governor holds its key. An answer is kept for
// BSECRET_MEMBER_TTL; a governor that cannot be read refuses the asker
// until it can. The asker is the identity key the route verified the
// request under, carried in ctx (termsroute.Caller).
const (
	// MaxMembers is the most askers whose membership is kept at once.
	MaxMembers = 10000
	// ReadTimeout is how long one governor's read is given.
	ReadTimeout = 30 * time.Second
)

// PrivateResults are the results the gate counts in bsecret_private_total.
var PrivateResults = []string{"served", "unauthenticated", "refused", "unknown"}

type known struct {
	crypts  map[string]bool
	unknown map[string]bool
	at      time.Time
}

// MembersOptions build Members.
type MembersOptions struct {
	// Crypts are the private crypts and the organizations each is served to.
	Crypts map[string]map[string]bool
	// Governors are the governors an organization's vaults in a crypt
	// name, from the index.
	Governors func(crypt, org string) []Governor
	// Groups reads a governor's groups that hold a key: borg's reader
	// (vread.Groups).
	Groups GroupReader
	Host   bmodule.Host
	TTL    time.Duration
	Now    func() time.Time
}

// GroupReader is what the gate needs of borg's reader: the keys the groups
// of the governor [hall, origin] hold, lowercase hex (vread.Groups).
type GroupReader interface {
	GroupMembers(ctx context.Context, hall string, origin [secrec.OriginLen]byte) (map[string]bool, error)
}

// ReadCache is how long one read of a governor, whatever it answered, is
// shared by every asker: a stream of askers costs one read per governor in
// it, not one each. It is below BSECRET_MEMBER_TTL's least, so a removal
// still reaches the gate within the TTL.
const ReadCache = 5 * time.Second

// govRead is one read of a governor: done closes when members and err are
// set; at is when it finished.
type govRead struct {
	done    chan struct{}
	members map[string]bool
	err     error
	at      time.Time
}

// Members is who a private crypt is served to.
type Members struct {
	o     MembersOptions
	mu    sync.Mutex
	known map[string]*known
	order []string
	now   func() time.Time
	reads map[Governor]*govRead
}

// NewMembers makes the gate.
func NewMembers(o MembersOptions) *Members {
	if o.TTL <= 0 {
		o.TTL = DefaultMemberTTL * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	m := &Members{o: o, known: map[string]*known{}, now: o.Now, reads: map[Governor]*govRead{}}
	for _, r := range PrivateResults {
		o.Host.Metrics().Preset("bsecret_private_total", map[string]string{"result": r})
	}
	return m
}

// Size is how many askers are known.
func (m *Members) Size() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.known)
}

// Any is whether the host has any private crypt.
func (m *Members) Any() bool { return len(m.o.Crypts) > 0 }

// IsPrivate is whether crypt is private.
func (m *Members) IsPrivate(crypt string) bool { _, ok := m.o.Crypts[crypt]; return ok }

// Prime settles which private crypts identity is served, unless what is
// known of it is younger than the TTL.
func (m *Members) Prime(ctx context.Context, identity string) {
	if !m.Any() || !keyHex(identity) {
		return
	}
	m.mu.Lock()
	if k := m.known[identity]; k != nil && m.now().Sub(k.at) < m.o.TTL {
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	crypts := map[string]bool{}
	unknown := map[string]bool{}
	for c, orgs := range m.o.Crypts {
		if orgs[identity] {
			crypts[c] = true
			continue
		}
		failed := false
	search:
		for org := range orgs {
			for _, g := range m.o.Governors(c, org) {
				r := m.memberOf(ctx, g, identity)
				if r == 1 {
					crypts[c] = true
					failed = false
					break search
				}
				if r < 0 {
					failed = true
				}
			}
		}
		if failed && !crypts[c] {
			unknown[c] = true
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.known[identity]; ok {
		delete(m.known, identity)
		for i, id := range m.order {
			if id == identity {
				m.order = append(m.order[:i], m.order[i+1:]...)
				break
			}
		}
	}
	for len(m.order) >= MaxMembers {
		delete(m.known, m.order[0])
		m.order = m.order[1:]
	}
	at := m.now()
	if len(unknown) > 0 {
		at = time.Time{}
	}
	m.known[identity] = &known{crypts: crypts, unknown: unknown, at: at}
	m.order = append(m.order, identity)
}

// memberOf is whether a group of the governor g holds identity, as borg's
// reader reads it: 1 yes, 0 no, -1 when the governor could not be read.
func (m *Members) memberOf(ctx context.Context, g Governor, identity string) int {
	members, err := m.read(ctx, g)
	if err != nil {
		return -1
	}
	if members[identity] {
		return 1
	}
	return 0
}

// read is the governor's members: one read at a time per governor, shared
// by every asker that waits on it, and its answer, a failure too, kept for
// ReadCache.
func (m *Members) read(ctx context.Context, g Governor) (map[string]bool, error) {
	if m.o.Groups == nil {
		return nil, fmt.Errorf("no borg reader")
	}
	m.mu.Lock()
	r := m.reads[g]
	if r != nil {
		select {
		case <-r.done:
			if m.now().Sub(r.at) >= ReadCache {
				r = nil
			}
		default:
		}
	}
	if r == nil {
		r = &govRead{done: make(chan struct{})}
		m.reads[g] = r
		m.mu.Unlock()
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ReadTimeout)
		r.members, r.err = m.o.Groups.GroupMembers(rctx, g.Hall, g.Origin)
		cancel()
		if r.err != nil {
			m.o.Host.Log("bsecret private crypt: a governor could not be read", map[string]any{"hall": g.Hall, "origin": hex.EncodeToString(g.Origin[:]), "err": r.err.Error()})
		}
		m.mu.Lock()
		r.at = m.now()
		close(r.done)
		m.mu.Unlock()
	} else {
		m.mu.Unlock()
	}
	select {
	case <-r.done:
		return r.members, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Check refuses a question about a private crypt from anyone it is not
// served to: by the host's own /lookup (no asker), and by the route for an
// asker that is neither one of the crypt's organizations nor a member of
// their groups. An asker the route verified is primed first.
func (m *Members) Check(ctx context.Context, crypt string) error {
	if _, private := m.o.Crypts[crypt]; !private {
		return nil
	}
	count := func(result string) {
		m.o.Host.Metrics().Inc("bsecret_private_total", map[string]string{"result": result}, 1)
	}
	identity, ok := termsroute.Caller(ctx)
	if !ok {
		count("unauthenticated")
		return fmt.Errorf("ls_bsecret: ask over BRC-104: crypt %s is private on this host; its terms route's /lookup answers the crypt's organizations and the members of their groups", crypt)
	}
	m.Prime(ctx, identity)
	m.mu.Lock()
	k := m.known[identity]
	m.mu.Unlock()
	switch {
	case k != nil && k.crypts[crypt]:
		count("served")
		return nil
	case k != nil && k.unknown[crypt]:
		count("unknown")
		return fmt.Errorf("ls_bsecret: membership unknown: crypt %s is private on this host, and no hall host could say whether this key is a member; ask again later", crypt)
	}
	count("refused")
	return fmt.Errorf("ls_bsecret: not served to this key: crypt %s is private on this host", crypt)
}
