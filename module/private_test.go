package module

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/bcommon/termsroute"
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
	clock = clock.Add(2 * time.Second)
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
