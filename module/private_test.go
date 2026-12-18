package module

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/bcommon/termsroute"
	"github.com/lightwebinc/bsecret/internal/secrec"
	"github.com/lightwebinc/bsecret/internal/testhost"
	"github.com/lightwebinc/bsecret/internal/vread"
)

// The private gate reads a governor's groups through borg's version 2
// reader over two hosts of its hall (borgtest.HTTPHost, through
// testhost.Borg): a member of a group is served, a key in no group and a
// removed member are refused, and a governor whose hosts do not answer
// leaves the asker unknown. The organization's own key is served without a
// read.
func TestPrivateMembersReadTheGovernor(t *testing.T) {
	ctx := context.Background()
	b := testhost.NewBorg("private")
	defer b.Close()
	key := func(name string) (*ec.PrivateKey, string) {
		k, err := ec.NewPrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		b.Member(name, k)
		return k, hex.EncodeToString(k.PubKey().Compressed())
	}
	_, alice := key("alice")
	_, bob := key("bob")
	_, carol := key("carol")
	ak, _ := hex.DecodeString(alice)
	bk, _ := hex.DecodeString(bob)
	g, err := b.CreateGroup("ops", ak, bk)
	if err != nil {
		t.Fatal(err)
	}
	const crypt, org = "example_hmqzvtkwrx", "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
	gov := Governor{Hall: b.Hall, Origin: b.Origin()}
	host := newFakeHost()
	gs := &vread.Groups{Bases: b.URLs(), Spends: b.Spends(), Headers: b.Headers()}
	clock := time.Unix(1_900_000_000, 0)
	m := NewMembers(MembersOptions{
		Crypts:    map[string]map[string]bool{crypt: {org: true}},
		Governors: func(_, _ string) []Governor { return []Governor{gov} },
		Groups:    gs, Host: host, TTL: 1, Now: func() time.Time { return clock },
	})
	ask := func(who string) error {
		return m.Check(termsroute.WithCaller(ctx, who), crypt)
	}
	for _, c := range []struct {
		who, want string
	}{{alice, ""}, {bob, ""}, {org, ""}, {carol, "not served"}} {
		err := ask(c.who)
		if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Fatalf("%s: %v, want %q", c.who[:8], err, c.want)
		}
	}
	if err := m.Check(ctx, crypt); err == nil {
		t.Fatal("an unauthenticated question is served")
	}
	if err := b.Remove(g, bk); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(ReadCache + time.Second)
	if err := ask(bob); err == nil || !strings.Contains(err.Error(), "not served") {
		t.Fatalf("bob, removed: %v", err)
	}
	if err := ask(alice); err != nil {
		t.Fatalf("alice, still a member: %v", err)
	}
	down := NewMembers(MembersOptions{
		Crypts:    map[string]map[string]bool{crypt: {org: true}},
		Governors: func(_, _ string) []Governor { return []Governor{gov} },
		Groups:    &vread.Groups{Bases: []string{"http://127.0.0.1:1", "http://127.0.0.1:2"}, Spends: b.Spends(), Headers: b.Headers()},
		Host:      host, TTL: 1, Now: func() time.Time { return clock },
	})
	if err := down.Check(termsroute.WithCaller(ctx, alice), crypt); err == nil || !strings.Contains(err.Error(), "membership unknown") {
		t.Fatalf("hosts down: %v", err)
	}
}

// BSECRET_PRIVATE needs two or more hall hosts and a chain view.
func TestPrivateConfigNeedsHostsAndChain(t *testing.T) {
	base := map[string]string{
		"BSECRET_CRYPTS": "example_hmqzvtkwrx", "BSECRET_STATE_DIR": t.TempDir(), "BSECRET_HEADERS_URL": "http://127.0.0.1:1",
		"BSECRET_LISTEN": "127.0.0.1:8080", "BSECRET_PAYEE_KEY": strings.Repeat("11", 32),
		"BSECRET_PRIVATE": "example_hmqzvtkwrx=02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
	}
	for _, c := range []struct{ hosts, chain, want string }{
		{"http://a.example", "woc:main", "2 or more"},
		{"http://a.example,http://b.example", "", "chain view"},
		{"http://a.example,http://b.example", "woc:main", ""},
	} {
		env := map[string]string{"BSECRET_HALL_URL": c.hosts, "BSECRET_CHAIN": c.chain}
		for k, v := range base {
			env[k] = v
		}
		_, err := ParseConfig(func(k string) string { return env[k] })
		if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("hosts %q chain %q: %v, want %q", c.hosts, c.chain, err, c.want)
		}
	}
}

// A restarted gate keeps what its reader verified (BorgMemoryFile): hosts
// that answer the governor from before a member was removed cannot serve
// that member again.
func TestPrivateMemorySurvivesARestart(t *testing.T) {
	ctx := context.Background()
	b := testhost.NewBorg("restart")
	defer b.Close()
	k, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	b.Member("bob", k)
	bob := hex.EncodeToString(k.PubKey().Compressed())
	ak, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	b.Member("alice", ak)
	g, err := b.CreateGroup("ops", ak.PubKey().Compressed(), k.PubKey().Compressed())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), BorgMemoryFile)
	clock := time.Unix(1_900_000_000, 0)
	gate := func() *Members {
		mem, err := vread.OpenFileMemory(path)
		if err != nil {
			t.Fatal(err)
		}
		gs := &vread.Groups{Bases: b.URLs(), Spends: b.Spends(), Headers: b.Headers()}
		gs.Remember(mem)
		return NewMembers(MembersOptions{
			Crypts:    map[string]map[string]bool{"example_hmqzvtkwrx": {strings.Repeat("02", 1) + strings.Repeat("ab", 32): true}},
			Governors: func(_, _ string) []Governor { return []Governor{{Hall: b.Hall, Origin: b.Origin()}} },
			Groups:    gs, Host: newFakeHost(), TTL: time.Second, Now: func() time.Time { return clock },
		})
	}
	askAs := func(m *Members, who string) error {
		return m.Check(termsroute.WithCaller(ctx, who), "example_hmqzvtkwrx")
	}
	ask := func(m *Members) error { return askAs(m, bob) }
	alice := hex.EncodeToString(ak.PubKey().Compressed())
	if err := ask(gate()); err != nil {
		t.Fatalf("bob, a member: %v", err)
	}
	if err := b.Remove(g, k.PubKey().Compressed()); err != nil {
		t.Fatal(err)
	}
	if err := ask(gate()); err == nil {
		t.Fatal("bob, removed, is served")
	}
	if fi, err := os.Stat(path); err != nil || fi.Size() == 0 {
		t.Fatalf("no reader memory on disk: %v", err)
	}
	// A restarted gate reads the memory the last run left: alice, still a
	// member, is served, and the governor's walk is held.
	if err := askAs(gate(), alice); err != nil {
		t.Fatalf("alice after a restart: %v", err)
	}
	mem, err := vread.OpenFileMemory(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := mem.Held(b.Hall, b.Origin()); !ok {
		t.Fatal("the governor's walk is not on disk")
	}
	// Memory that has seen the group further than the hosts answer (as a
	// run before a rollback would have) is kept across a restart: the
	// group reads as behind, and alice is refused rather than read from an
	// older state.
	id, err := vread.ParseGroup(g)
	if err != nil {
		t.Fatal(err)
	}
	if err := mem.See(b.Hall, b.Origin(), id, 1<<20, 1<<20); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(ReadCache + time.Second)
	if err := askAs(gate(), alice); err == nil {
		t.Fatal("a group older than the memory on disk served alice")
	}
}

// A halted governor serves none of its members.
func TestPrivateHaltedGovernorRefuses(t *testing.T) {
	ctx := context.Background()
	b := testhost.NewBorg("halted")
	defer b.Close()
	k, _ := ec.NewPrivateKey()
	b.Member("bob", k)
	if _, err := b.CreateGroup("ops", k.PubKey().Compressed()); err != nil {
		t.Fatal(err)
	}
	b.Halt()
	m := NewMembers(MembersOptions{
		Crypts:    map[string]map[string]bool{"example_hmqzvtkwrx": {"02" + strings.Repeat("ab", 32): true}},
		Governors: func(_, _ string) []Governor { return []Governor{{Hall: b.Hall, Origin: b.Origin()}} },
		Groups:    &vread.Groups{Bases: b.URLs(), Spends: b.Spends(), Headers: b.Headers()}, Host: newFakeHost(),
	})
	if err := m.Check(termsroute.WithCaller(ctx, hex.EncodeToString(k.PubKey().Compressed())), "example_hmqzvtkwrx"); err == nil {
		t.Fatal("a member of a halted governor is served")
	}
}

// countingReader counts reads and blocks each until release closes.
type countingReader struct {
	mu      sync.Mutex
	n       int
	release chan struct{}
	err     error
}

func (c *countingReader) GroupMembers(context.Context, string, [secrec.OriginLen]byte) (map[string]bool, error) {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
	<-c.release
	return map[string]bool{}, c.err
}

// Many askers at once cost one read of a governor, and a failed read is
// kept for ReadCache: an asker cannot make the gate read for it.
func TestPrivateReadsAreSharedAndCached(t *testing.T) {
	ctx := context.Background()
	gov := Governor{Hall: "example_hall_vkqzmtrwxp"}
	clock := time.Unix(1_900_000_000, 0)
	var cmu sync.Mutex
	now := func() time.Time { cmu.Lock(); defer cmu.Unlock(); return clock }
	cr := &countingReader{release: make(chan struct{}), err: errors.New("down")}
	m := NewMembers(MembersOptions{
		Crypts:    map[string]map[string]bool{"example_hmqzvtkwrx": {"02" + strings.Repeat("ab", 32): true}},
		Governors: func(_, _ string) []Governor { return []Governor{gov} },
		Groups:    cr, Host: newFakeHost(), TTL: time.Second, Now: now,
	})
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		k, _ := ec.NewPrivateKey()
		who := hex.EncodeToString(k.PubKey().Compressed())
		wg.Add(1)
		go func() { defer wg.Done(); _ = m.Check(termsroute.WithCaller(ctx, who), "example_hmqzvtkwrx") }()
	}
	time.Sleep(100 * time.Millisecond)
	close(cr.release)
	wg.Wait()
	k, _ := ec.NewPrivateKey()
	if err := m.Check(termsroute.WithCaller(ctx, hex.EncodeToString(k.PubKey().Compressed())), "example_hmqzvtkwrx"); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("a cached failure: %v", err)
	}
	if cr.n != 1 {
		t.Fatalf("%d reads for 21 askers within the cache, want 1", cr.n)
	}
	cmu.Lock()
	clock = clock.Add(ReadCache)
	cmu.Unlock()
	k, _ = ec.NewPrivateKey()
	_ = m.Check(termsroute.WithCaller(ctx, hex.EncodeToString(k.PubKey().Compressed())), "example_hmqzvtkwrx")
	if cr.n != 2 {
		t.Fatalf("%d reads after the cache expired, want 2", cr.n)
	}
}

// BSECRET_MEMBER_TTL is at most 600 seconds; BSECRET_HALL_URL is
// normalized and one host listed twice is refused.
func TestPrivateConfigBounds(t *testing.T) {
	base := map[string]string{
		"BSECRET_CRYPTS": "example_hmqzvtkwrx", "BSECRET_STATE_DIR": t.TempDir(), "BSECRET_HEADERS_URL": "http://127.0.0.1:1",
		"BSECRET_LISTEN": "127.0.0.1:8080", "BSECRET_PAYEE_KEY": strings.Repeat("11", 32), "BSECRET_CHAIN": "woc:main",
		"BSECRET_PRIVATE":  "example_hmqzvtkwrx=02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
		"BSECRET_HALL_URL": "http://a.example,http://b.example",
	}
	cfg := func(k, v string) (*Config, error) {
		env := map[string]string{k: v}
		for x, y := range base {
			if x != k {
				env[x] = y
			}
		}
		return ParseConfig(func(k string) string { return env[k] })
	}
	if c, err := cfg("BSECRET_MEMBER_TTL", "600"); err != nil || c.MemberTTL != 600*time.Second {
		t.Fatalf("600: %v", err)
	}
	if _, err := cfg("BSECRET_MEMBER_TTL", "601"); err == nil || !strings.Contains(err.Error(), "above 600") {
		t.Fatalf("601: %v", err)
	}
	for _, c := range []struct{ raw, want string }{
		{"HTTP://A.Example:80/,http://b.example", "http://a.example,http://b.example"},
		{"https://a.example:443/x/,https://a.example:8443", "https://a.example/x,https://a.example:8443"},
		{"http://a.example,HTTP://A.EXAMPLE:80/", "names a host already listed"},
		{"http://a.example/,http://a.example", "names a host already listed"},
		{"http://user@a.example,http://b.example", "not an http or https base URL"},
	} {
		got, err := ParseHallURLs(c.raw)
		if err != nil {
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("%q: %v, want %q", c.raw, err, c.want)
			}
			continue
		}
		if strings.Join(got, ",") != c.want {
			t.Errorf("%q: %v, want %q", c.raw, got, c.want)
		}
	}
	if _, err := cfg("BSECRET_HALL_URL", "http://a.example,http://A.example:80"); err == nil {
		t.Fatal("one host twice passes as two")
	}
}
