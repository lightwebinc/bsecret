package module

import (
	"context"
	"encoding/hex"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"

	bmodule "github.com/lightwebinc/bcommon/module"

	"github.com/lightwebinc/bsecret/internal/secrec"
	"github.com/lightwebinc/bsecret/internal/testmint"
	"github.com/lightwebinc/bsecret/internal/vectors"
)

// The TypeScript module's scenario tests (host/src/ls_bsecret.test.ts and
// review.test.ts), ported to the Go module over objects testmint makes
// fresh: the pages of each class, the bound on tokens at one seq,
// retention, and a reorganization's two branches.

const scenarioHall = "example_hall_vkqzmtrwxp"

var scenarioGroup = func() (g [secrec.GroupIDLen]byte) {
	b, _ := hex.DecodeString("406504d3fbe1ae098f09a49dffa12222")
	copy(g[:], b)
	return
}()

// scenarioFile is the configuration the scenario rigs mount with: the
// vectors' crypt and the module's bounds.
var scenarioFile = &txFile{Crypt: vectors.Crypt, Topic: "tm_bsecret_" + vectors.Crypt, MaxBEEF: 262144, MaxSweepInputs: 1024}

func scenarioRig(t *testing.T, c *testmint.Chain, journal *MemoryJournal, now func() time.Time) *rig {
	t.Helper()
	return setup(t, scenarioFile, c.Headers, journal, now)
}

// restarted is a second module over r's journal and storage, restored from
// rows (r's unspent rows when nil).
func (r *rig) restarted(t *testing.T, c *testmint.Chain, rows []bmodule.Output, now func() time.Time) *rig {
	t.Helper()
	again := setup(t, scenarioFile, c.Headers, &MemoryJournal{Lines: append([]Line(nil), r.journal.Lines...)}, now)
	again.storage = r.storage
	if rows == nil {
		rows = r.storage.utxos(r.topic, true)
	}
	if _, err := again.ls.Restore(context.Background(), rows, r.storage); err != nil {
		t.Fatal(err)
	}
	return again
}

func (r *rig) put(t *testing.T, vs ...*testmint.Version) {
	t.Helper()
	for _, v := range vs {
		r.admitTx(t, fmt.Sprintf("%s@%d", v.Name, v.Secret.Version), v.Tx)
	}
}

func (r *rig) admitTx(t *testing.T, what string, tx *transaction.Transaction) {
	t.Helper()
	b, err := tx.AtomicBEEF(false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.submit(b)
	if err != nil || len(got) != 1 || got[0] != 0 {
		t.Fatalf("%s: admitted %v, %v; want [0]", what, got, err)
	}
}

func (r *rig) mint(t *testing.T, ms ...*testmint.Minted) {
	t.Helper()
	for _, m := range ms {
		got, err := r.submit(m.BEEF)
		if err != nil || len(got) != 1 || got[0] != 0 {
			t.Fatalf("seq %d: admitted %v, %v; want [0]", m.Rec.Seq, got, err)
		}
	}
}

func txids(ms []*testmint.Minted) []string {
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = m.Txid()
	}
	return out
}

func vq(v *testmint.Vault, kv ...string) map[string]string {
	q := map[string]string{"crypt": v.Owner.Crypt, "org": v.Owner.Hex(), "vault": v.IDHex()}
	for i := 0; i+1 < len(kv); i += 2 {
		q[kv[i]] = kv[i+1]
	}
	return q
}

// cHex is a transaction's commitment: its txid in hash byte order, hex.
func cHex(tx *transaction.Transaction) string { return hexOf([32]byte(*tx.TxID())) }

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// TestScenarioPages: 64 tokens or 16 carriers a page, in order, strictly
// after the cursor, never splitting a seq, a secret or a version.
func TestScenarioPages(t *testing.T) {
	ver, tok := must[*testmint.Version](t), must[*testmint.Minted](t)
	chain := testmint.NewChain(82000)
	r := scenarioRig(t, chain, nil, nil)
	owner := testmint.NewOwner(vectors.Crypt, "page owner", chain, 130, 70)
	e0 := testmint.EpochOf("pages", 0)
	vault := owner.Vault("pages", scenarioHall, scenarioGroup, e0)
	// 20 secrets, labeled alternately; one of them carried twice.
	var first []*testmint.Version
	for i := range 20 {
		label := "public"
		if i%2 == 0 {
			label = "internal"
		}
		first = append(first, ver(vault.Version(fmt.Sprintf("s/%02d", i), fmt.Sprintf("value %d", i), testmint.VersionOpts{Label: label})))
	}
	tok(vault.Token(testmint.Change{Create: first}))
	r.put(t, first...)
	sorted := append([]*testmint.Version(nil), first...)
	sort.Slice(sorted, func(i, j int) bool { return hexOf(sorted[i].Secret.ID) < hexOf(sorted[j].Secret.ID) })
	// The sixteenth secret the host will answer (s/00 is updated below and
	// answers nothing).
	var answering []*testmint.Version
	for _, x := range sorted {
		if x.Name != "s/00" {
			answering = append(answering, x)
		}
	}
	twinOf := answering[15]
	// The same record on a second funding output: the same version, carried twice.
	twin, err := testmint.Carrier(owner.SecretTree, owner.NextSecretVout(), owner.Party, twinOf.Record)
	if err != nil {
		t.Fatal(err)
	}
	r.admitTx(t, "twin", twin)
	// 69 more tokens: 70 in all.
	for n := 2; n <= 70; n++ {
		tok(vault.Token(testmint.Change{Update: []*testmint.Version{ver(vault.Version("s/00", fmt.Sprintf("value %d", n), testmint.VersionOpts{}))}}))
	}
	r.mint(t, vault.History...)

	audit := map[string]string{"crypt": vectors.Crypt, "audit": owner.Hex(), "vault": vault.IDHex()}
	with := func(q map[string]string, k, v string) map[string]string {
		c := map[string]string{k: v}
		for a, b := range q {
			c[a] = b
		}
		return c
	}
	want(t, "audit page 1", r.answer(audit), txids(vault.History[:64]))
	want(t, "audit page 2", r.answer(with(audit, "after", "63")), txids(vault.History[64:]))
	want(t, "audit past the end", r.answer(with(audit, "after", "69")), []string{})

	// secrets: 16 carriers a page; the secret carried twice is not split
	// across two pages. s/00 was updated 69 times and none of its later
	// carriers was published: the host holds no carrier of its listed
	// version, and answers none.
	pair := sortedCopy([]string{twinOf.Txid(), twin.TxID().String()})
	var expect []string
	for _, x := range answering {
		if x == twinOf {
			expect = append(expect, pair...)
		} else {
			expect = append(expect, x.Txid())
		}
	}
	all := map[string]string{"crypt": vectors.Crypt, "org": owner.Hex(), "secretsOf": vault.IDHex()}
	p1, err := r.outputs(all)
	if err != nil {
		t.Fatal(err)
	}
	if len(p1) != 15 {
		t.Fatalf("secretsOf page 1: %d carriers, want 15: the sixteenth and seventeenth carriers are one secret, and the page stops before it", len(p1))
	}
	cursor := func(a answered) string {
		s, err := secrec.CarrierRecord(*a.tx.Outputs[0].LockingScript)
		if err != nil {
			t.Fatal(err)
		}
		return hexOf(s.ID)
	}
	p2, err := r.outputs(with(all, "after", cursor(p1[len(p1)-1])))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range append(p1, p2...) {
		got = append(got, a.txid)
	}
	want(t, "secretsOf, both pages", got, expect)
	want(t, "secretsOf past the end", r.answer(with(all, "after", cursor(p2[len(p2)-1]))), []string{})
	// label: the same set, filtered.
	var internal []string
	for _, x := range answering {
		if x.Secret.Label != "internal" {
			continue
		}
		if x == twinOf {
			internal = append(internal, pair...)
		} else {
			internal = append(internal, x.Txid())
		}
	}
	want(t, "label", r.answer(vq(vault, "label", "internal")), internal)

	// history: 16 carriers a page, by version.
	hv := owner.Vault("history", scenarioHall, scenarioGroup, e0)
	var versions []*testmint.Version
	for n := 1; n <= 20; n++ {
		versions = append(versions, ver(hv.Version("h", fmt.Sprintf("value %d", n), testmint.VersionOpts{})))
	}
	r.put(t, versions...)
	ids := func(vs []*testmint.Version) []string {
		out := []string{}
		for _, v := range vs {
			out = append(out, v.Txid())
		}
		return out
	}
	h := map[string]string{"crypt": vectors.Crypt, "history": owner.Hex(), "vault": hv.IDHex(), "secret": hv.SecretHex("h")}
	want(t, "history page 1", r.answer(h), ids(versions[:16]))
	want(t, "history page 2", r.answer(with(h, "after", "16")), ids(versions[16:]))
	var pending []string
	for i := len(versions) - 1; i >= 12; i-- {
		pending = append(pending, versions[i].Txid())
	}
	want(t, "pending: the 8 highest versions", r.answer(vq(hv, "pending", hv.SecretHex("h"))), pending)

	// vaults: the latest rooted token of each, by vault identifier, 64 a page.
	many := []*testmint.Vault{vault}
	for i := range 66 {
		x := owner.Vault(fmt.Sprintf("v %d", i), scenarioHall, scenarioGroup, e0)
		r.mint(t, tok(x.Token(testmint.Change{})))
		many = append(many, x)
	}
	sort.Slice(many, func(i, j int) bool { return many[i].IDHex() < many[j].IDHex() })
	tips := func(vs []*testmint.Vault) []string {
		out := []string{}
		for _, v := range vs {
			out = append(out, v.Tip.Txid())
		}
		return out
	}
	vs := map[string]string{"crypt": vectors.Crypt, "vaultsOf": owner.Hex()}
	want(t, "vaultsOf page 1", r.answer(vs), tips(many[:64]))
	want(t, "vaultsOf page 2", r.answer(with(vs, "after", many[63].IDHex())), tips(many[64:]))
}

// TestScenarioSeqBound: at most 8 tokens are kept at one seq, rooted
// before others, then the lowest txids; a restart reaches the same eight.
func TestScenarioSeqBound(t *testing.T) {
	tok := must[*testmint.Minted](t)
	chain := testmint.NewChain(83000)
	r := scenarioRig(t, chain, nil, nil)
	owner := testmint.NewOwner(vectors.Crypt, "crowd owner", chain, 64, 8)
	vault := owner.Vault("crowd", scenarioHall, scenarioGroup, testmint.EpochOf("crowd", 0))
	t0 := tok(vault.Token(testmint.Change{}))
	// Two tokens at seq 1 that both spend seq 0: only one is offered to the host.
	hidden := vault.Fork()
	t1 := tok(vault.Token(testmint.Change{}))
	h1 := tok(hidden.Token(testmint.Change{Mutate: func(v *secrec.Vault) { v.Name = "hidden branch" }}))
	r.mint(t, t0, t1)
	if h1.Rec.Seq != 1 {
		t.Fatalf("the hidden token is at seq %d", h1.Rec.Seq)
	}
	// Ten tokens at seq 2 on the hidden one: admitted, each on its parent's
	// bytes, and pending.
	var strays []*testmint.Minted
	for i := range 10 {
		f := hidden.Fork()
		strays = append(strays, tok(f.Token(testmint.Change{Mutate: func(v *secrec.Vault) { v.Created += uint64(i) }})))
	}
	r.mint(t, strays...)
	low := sortedCopy(txids(strays))
	want(t, "the eight lowest txids", r.answer(vq(vault, "seq", "2")), low[:MaxPerSeq])
	kept := 0
	for _, l := range r.host.lines {
		if l == "ls_bsecret kept no more tokens at this seq" {
			kept++
		}
	}
	if kept != 2 {
		t.Errorf("%d tokens turned away from a full seq, want 2", kept)
	}
	// A token at seq 2 that descends from the held chain takes a place
	// whatever its txid.
	t2 := tok(vault.Token(testmint.Change{}))
	r.mint(t, t2)
	if !r.ls.Rooted(t2.Txid()) {
		t.Fatal("the held chain's token at seq 2 is not rooted")
	}
	at2 := r.answer(vq(vault, "seq", "2"))
	if len(at2) != MaxPerSeq {
		t.Fatalf("%d tokens kept at seq 2, want %d", len(at2), MaxPerSeq)
	}
	var others, lowOthers []string
	has := false
	for _, x := range at2 {
		if x == t2.Txid() {
			has = true
		} else {
			others = append(others, x)
		}
	}
	for _, x := range low {
		if x != t2.Txid() {
			lowOthers = append(lowOthers, x)
		}
	}
	if !has {
		t.Fatal("the rooted token at seq 2 lost its place")
	}
	want(t, "the rest are the lowest strays", others, lowOthers[:MaxPerSeq-1])
	want(t, "latest", r.answer(vq(vault)), []string{t2.Txid()})
	// A restart reads every stored token again and reaches the same eight.
	again := r.restarted(t, chain, nil, nil)
	want(t, "seq 2 after a restart", again.answer(vq(vault, "seq", "2")), at2)
}

// TestScenarioRetention: the floors of 31 days and 24 hours, the clock of
// a replaced version, and the sticky dropped winner.
func TestScenarioRetention(t *testing.T) {
	ver, tok := must[*testmint.Version](t), must[*testmint.Minted](t)
	ctx := context.Background()
	const day = 86400
	now := int64(1_800_000_000)
	clock := func() time.Time { return time.Unix(now, 0) }
	chain := testmint.NewChain(85000)
	r := scenarioRig(t, chain, nil, clock)
	owner := testmint.NewOwner(vectors.Crypt, "retention owner", chain, 64, 8)
	e0 := testmint.EpochOf("retention", 0)
	vault := owner.Vault("retention", scenarioHall, scenarioGroup, e0)
	none := testmint.VersionOpts{}
	a1 := ver(vault.Version("a", "one", none))
	b1 := ver(vault.Version("b", "one", none))
	t0 := tok(vault.Token(testmint.Change{Create: []*testmint.Version{a1, b1}}))
	stray := ver(vault.Version("stray", "never listed", none))
	swept := ver(vault.Version("swept", "retracted", none))
	nowhere := owner.Vault("never minted", scenarioHall, scenarioGroup, e0)
	orphan := ver(nowhere.Version("orphan", "its vault has no chain here", none))
	r.put(t, a1, b1, stray, swept, orphan)
	r.mint(t, t0)
	held := func(what string, w ...bool) {
		t.Helper()
		r.ls.Prune(ctx)
		for i, x := range []*testmint.Version{a1, b1, stray, swept, orphan} {
			if got := r.ls.Holds(cHex(x.Tx)); got != w[i] {
				t.Errorf("%s: %s held %v, want %v", what, x.Name, got, w[i])
			}
		}
	}
	// 24 hours for an unlisted carrier of a vault the host holds no rooted
	// chain of.
	now += day - 1
	held("a second before 24 hours", true, true, true, true, true)
	now++
	held("24 hours", true, true, true, true, false)
	if r.storage.has(orphan.Txid()) {
		t.Error("the dropped orphan is still in storage")
	}
	// Ten days in: version 2 of a is listed, and the sweep arrives.
	now += 9 * day
	a2 := ver(vault.Version("a", "two", none))
	t1 := tok(vault.Token(testmint.Change{Update: []*testmint.Version{a2}}))
	r.put(t, a2)
	r.mint(t, t1)
	sw, err := testmint.Sweep(owner.SecretTree, []uint32{swept.Vout}, owner.Party, chain)
	if err != nil {
		t.Fatal(err)
	}
	r.admitTx(t, "sweep", sw)
	// 31 days after the host first saw it, the unlisted carrier goes; the
	// others have later clocks.
	now += 21*day - 1
	held("a second before 31 days", true, true, true, true, false)
	now++
	held("31 days", true, true, false, true, false)
	// 31 days after the token that replaced it was first seen, version 1
	// of a goes; 31 days after its sweep, the retracted one.
	now += 10*day - 1
	held("a second before 31 days after the replacement", true, true, false, true, false)
	now++
	held("31 days after the replacement and the sweep", false, true, false, false, false)
	// A listed version the set holds is kept for as long as it is current,
	// and so is the token trail.
	now += 3650 * day
	held("ten years on", false, true, false, false, false)
	if !r.ls.Holds(cHex(a2.Tx)) {
		t.Error("the current version of a is not held")
	}
	want(t, "the token trail", r.answer(map[string]string{"crypt": vectors.Crypt, "audit": owner.Hex(), "vault": vault.IDHex()}), txids([]*testmint.Minted{t0, t1}))
	if n := r.host.count("bsecret_dropped_total", map[string]string{"why": "retention"}); n != 4 {
		t.Errorf("bsecret_dropped_total{why=retention} %v, want 4", n)
	}
	// The dropped winner closes its outpoint for good: a later carrier on
	// it, lower or not, is never answered.
	op := fmt.Sprintf("%s.%d", owner.SecretTree.TxID().String(), a1.Vout)
	if row, ok := r.ls.OutpointRow(op); !ok || !row.Dropped {
		t.Fatalf("the row of a@1's outpoint: %+v %v, want dropped", row, ok)
	}
	for i := range 4 {
		delete(vault.Last, "a")
		vout := a1.Vout
		again := ver(vault.Version("a", fmt.Sprintf("on the dropped outpoint %d", i), testmint.VersionOpts{Vout: &vout}))
		r.put(t, again)
		if st, _ := r.ls.Status(ctx, cHex(again.Tx)); st != secrec.StatusSuperseded {
			t.Errorf("a carrier on the dropped outpoint is %q, want superseded", st)
		}
	}
	vault.Last["a"] = a2
	want(t, "a@1", r.answer(vq(vault, "secret", vault.SecretHex("a"), "version", "1")), []string{})
	b, err := a1.Tx.AtomicBEEF(false)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := r.submit(b); err != nil || len(got) != 0 {
		t.Errorf("a dropped carrier offered again: %v, %v; want a duplicate", got, err)
	}
	// The rows outlive what they describe, across a restart.
	again := r.restarted(t, chain, nil, clock)
	if row, ok := again.ls.OutpointRow(op); !ok || !row.Dropped {
		t.Errorf("after a restart the row of a@1's outpoint is %+v %v, want dropped", row, ok)
	}
	if row, _ := again.ls.OutpointRow(fmt.Sprintf("%s.%d", owner.SecretTree.TxID().String(), swept.Vout)); len(row.Sweeps) != 1 || row.Sweeps[0] != sw.TxID().String() {
		t.Errorf("after a restart the swept outpoint's sweeps are %v", row.Sweeps)
	}
	want(t, "a@1 after a restart", again.answer(vq(vault, "secret", vault.SecretHex("a"), "version", "1")), []string{})
	for _, c := range []struct {
		v    *testmint.Version
		want bool
	}{{a1, false}, {a2, true}, {b1, true}} {
		if got := again.ls.Holds(cHex(c.v.Tx)); got != c.want {
			t.Errorf("after a restart %s@%d held %v, want %v", c.v.Name, c.v.Secret.Version, got, c.want)
		}
	}
}

// TestScenarioReorganization: two rooted tokens at one seq are both
// answered, each branch folded on its own, and the set is that of the one
// the host's headers hold.
func TestScenarioReorganization(t *testing.T) {
	ver, tok := must[*testmint.Version](t), must[*testmint.Minted](t)
	ctx := context.Background()
	chain := testmint.NewChain(90000)
	r := scenarioRig(t, chain, nil, nil)
	owner := testmint.NewOwner(vectors.Crypt, "reorg owner", chain, 64, 8)
	vault := owner.Vault("reorg", scenarioHall, scenarioGroup, testmint.EpochOf("reorg", 0))
	none := testmint.VersionOpts{}
	a1 := ver(vault.Version("a", "one", none))
	t0 := tok(vault.Token(testmint.Change{Create: []*testmint.Version{a1}}))
	// Two tokens spend seq 0's output: one mined first and orphaned, one
	// mined in its place.
	other := vault.Fork()
	a2 := ver(vault.Version("a", "two, on the first branch", none))
	first := tok(vault.Token(testmint.Change{Update: []*testmint.Version{a2}}))
	a2b := ver(other.Version("a", "two, on the second branch", none))
	second := tok(other.Token(testmint.Change{Update: []*testmint.Version{a2b}}))
	r.put(t, a1, a2, a2b)
	r.mint(t, t0, first, second)
	pair := sortedCopy(txids([]*testmint.Minted{first, second}))
	for _, m := range []*testmint.Minted{first, second} {
		if st, _ := r.ls.TokenStatus(m.Txid()); st != secrec.StatusConsistent || !r.ls.Rooted(m.Txid()) {
			t.Fatalf("seq 1 %s: %s, rooted %v", m.Txid(), st, r.ls.Rooted(m.Txid()))
		}
	}
	want(t, "every candidate at the highest seq", r.answer(vq(vault)), pair)
	audit := map[string]string{"crypt": vectors.Crypt, "audit": owner.Hex(), "vault": vault.IDHex()}
	want(t, "the trail", r.answer(audit), append([]string{t0.Txid()}, pair...))
	type use struct{ carrier, token string }
	used := func(x *rig) use {
		t.Helper()
		outs, err := x.outputs(vq(vault, "secret", vault.SecretHex("a")))
		if err != nil || len(outs) == 0 {
			t.Fatalf("secret a: %v, %v", outs, err)
		}
		c, err := secrec.DecodeContext(outs[0].context)
		if err != nil {
			t.Fatal(err)
		}
		return use{outs[0].txid, hashToDisplay(c.Token)}
	}
	lowest := use{a2b.Txid(), second.Txid()}
	if pair[0] == first.Txid() {
		lowest = use{a2.Txid(), first.Txid()}
	}
	// Both proofs verify in the host's headers: it cannot tell, and uses
	// the lowest txid.
	if got := used(r); got != lowest {
		t.Errorf("both verify: %+v, want %+v", got, lowest)
	}
	status := func(x *rig, vs ...*testmint.Version) []string {
		out := []string{}
		for _, v := range vs {
			st, _ := x.ls.Status(ctx, cHex(v.Tx))
			out = append(out, st)
		}
		return out
	}
	// The first block leaves the best chain: the answer uses the second
	// branch, and names it; a carrier's status is taken against that branch.
	h1, h2 := first.Tx.MerklePath.BlockHeight, second.Tx.MerklePath.BlockHeight
	root1 := chain.Orphan(h1)
	fresh := r.restarted(t, chain, nil, nil)
	if got := used(fresh); got != (use{a2b.Txid(), second.Txid()}) {
		t.Errorf("first orphaned: %+v", got)
	}
	want(t, "first orphaned: statuses", status(fresh, a2, a2b), []string{secrec.StatusMismatched, secrec.StatusListed})
	// The other way round.
	chain.Restore(h1, root1)
	root2 := chain.Orphan(h2)
	fresh = r.restarted(t, chain, nil, nil)
	if got := used(fresh); got != (use{a2.Txid(), first.Txid()}) {
		t.Errorf("second orphaned: %+v", got)
	}
	want(t, "second orphaned: statuses", status(fresh, a2, a2b), []string{secrec.StatusListed, secrec.StatusMismatched})
	// Neither verifies: the lowest txid, and both are still answered as latest.
	chain.Orphan(h1)
	fresh = r.restarted(t, chain, nil, nil)
	if got := used(fresh); got != lowest {
		t.Errorf("neither verifies: %+v, want %+v", got, lowest)
	}
	want(t, "a tip whose stored proof no longer verifies is not hidden", fresh.answer(vq(vault)), pair)
	chain.Restore(h1, root1)
	chain.Restore(h2, root2)
	// A held token offered again is a duplicate.
	if got, err := r.submit(first.BEEF); err != nil || len(got) != 0 {
		t.Errorf("a held token offered again: %v, %v; want a duplicate", got, err)
	}
	// The chain goes on from the second: the higher seq is the latest, and
	// the first branch stays in the trail.
	a3 := ver(other.Version("a", "three", none))
	third := tok(other.Token(testmint.Change{Update: []*testmint.Version{a3}}))
	r.put(t, a3)
	r.mint(t, third)
	want(t, "latest after seq 2", r.answer(vq(vault)), []string{third.Txid()})
	if got := used(r); got != (use{a3.Txid(), third.Txid()}) {
		t.Errorf("after seq 2: %+v", got)
	}
	want(t, "the trail after seq 2", r.answer(audit), append(append([]string{t0.Txid()}, pair...), third.Txid()))
	want(t, "statuses after seq 2", status(r, a2, a2b, a3), []string{secrec.StatusMismatched, secrec.StatusListed, secrec.StatusListed})
	// Retraction follows the sweeps a host holds, not its view of the best chain.
	sw, err := testmint.Sweep(owner.SecretTree, []uint32{a3.Vout}, owner.Party, chain)
	if err != nil {
		t.Fatal(err)
	}
	r.admitTx(t, "sweep", sw)
	chain.Orphan(sw.MerklePath.BlockHeight)
	want(t, "retracted", status(r, a3), []string{secrec.StatusRetracted})
	want(t, "a retracted version is not answered", r.answer(vq(vault, "secret", vault.SecretHex("a"))), []string{})
	want(t, "spent", r.answer(map[string]string{"crypt": vectors.Crypt, "spent": fmt.Sprintf("%s.%d", owner.SecretTree.TxID().String(), a3.Vout)}), []string{sw.TxID().String()})
	// A restart in any order of rows reaches the same branches.
	rows := r.storage.utxos(r.topic, true)
	reversed := make([]bmodule.Output, 0, len(rows))
	for i := len(rows) - 1; i >= 0; i-- {
		reversed = append(reversed, rows[i])
	}
	for _, order := range [][]bmodule.Output{rows, reversed} {
		x := r.restarted(t, chain, order, nil)
		for _, m := range []*testmint.Minted{t0, first, second, third} {
			if st, _ := x.ls.TokenStatus(m.Txid()); st != secrec.StatusConsistent || !x.ls.Rooted(m.Txid()) {
				t.Errorf("restored seq %d %s: %s, rooted %v", m.Rec.Seq, m.Txid(), st, x.ls.Rooted(m.Txid()))
			}
		}
		want(t, "latest, restored", x.answer(vq(vault)), []string{third.Txid()})
		want(t, "retracted, restored", status(x, a3), []string{secrec.StatusRetracted})
	}
}

// hashToDisplay is a hash-order txid in display order.
func hashToDisplay(h [32]byte) string {
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		h[i], h[j] = h[j], h[i]
	}
	return hex.EncodeToString(h[:])
}
