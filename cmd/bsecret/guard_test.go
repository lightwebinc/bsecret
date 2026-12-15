package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/homelock"

	"github.com/lightwebinc/borg/borgrec"
	"github.com/lightwebinc/borg/reader"

	"github.com/lightwebinc/bcommon/unicast"
	"github.com/lightwebinc/bsecret/internal/engine"
	"github.com/lightwebinc/bsecret/internal/limits"
	"github.com/lightwebinc/bsecret/internal/secrec"
	"github.com/lightwebinc/bsecret/internal/state"
	"github.com/lightwebinc/bsecret/internal/testhost"
	"github.com/lightwebinc/bsecret/internal/vread"
)

// An audit that stops before it folds anything (the group's epochs are not
// one chain) gives no status per token; the report lists the tokens all the
// same, and says they were not folded.
func TestAnAuditThatStopsEarlyListsItsTokens(t *testing.T) {
	rec := &secrec.Vault{Seq: 0, Root: secrec.SetRoot(nil)}
	toks := []*vread.Tok{{Txid: "aa", Token: &secrec.VaultToken{Vault: rec}}}
	rep := secrec.Audit([]secrec.Mined{{Vault: rec}}, []secrec.EpochEvent{{Epoch: 0}, {Epoch: 2, EpochID: [32]byte{1}}})
	if rep.OK || len(rep.Statuses) != 0 {
		t.Fatalf("epochs 0 and 2 are not one chain: ok %v, statuses %v", rep.OK, rep.Statuses)
	}
	got := auditTokens(toks, rep.Statuses)
	if len(got) != 1 || got[0].Status != "not folded" {
		t.Fatalf("tokens of an audit that stopped early: %+v", got)
	}
}

// sweepVersion retracts one version of the organization's only vault, as
// its owner: a sweep of the funding output its carrier spent.
func (h *harness) sweepVersion(version uint64) { h.sweepVersionAs("org", version) }

// sweepVersionAs is sweepVersion from the home name.
func (h *harness) sweepVersionAs(name string, version uint64) {
	h.t.Helper()
	ctx := context.Background()
	g, _, errb := h.global(name)
	w, err := g.openWriter(ctx)
	if err != nil {
		h.t.Fatalf("%v\n%s", err, errb)
	}
	defer w.close(ctx, g)
	v := &w.h.st.Vaults[0]
	for i := range v.Versions {
		if x := &v.Versions[i]; x.Version == version {
			if _, err := w.eng.Retract(ctx, v.Crypt, x.Tree, []uint32{x.Vout}); err != nil {
				h.t.Fatalf("sweep of version %d: %v\n%s", version, err, errb)
			}
			return
		}
	}
	h.t.Fatalf("the home holds no version %d", version)
}

// forgetSweeps makes both hosts lose every sweep they hold, so that they
// answer what it retracted again and only the chain source shows the spend.
func (h *harness) forgetSweeps() {
	for _, host := range []*testhost.Host{h.a, h.b} {
		for _, id := range host.Txids("sweep") {
			host.Forget(id)
		}
	}
}

// In an interval vault a retracted version is not a link: a reader takes
// the highest version it can link below it, and says a later one exists.
func TestNothingLinksThroughARetractedVersion(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault("-anchor", "interval")
	h.put("svc/token", "t1")
	h.put("svc/token", "t2", "-defer")
	h.put("svc/token", "t3", "-defer")
	h.put("svc/token", "t4", "-defer")
	// The top link is retracted, and the hosts lost the sweep: the reader
	// falls back to the highest version that is not.
	h.sweepVersion(4)
	h.forgetSweeps()
	r := h.must("alice", "get", "svc/token")
	if r.stdout != "t3" || !strings.Contains(r.stderr, "version 4 is retracted") || !strings.Contains(r.stderr, "a later version exists") {
		t.Fatalf("a retracted top link: %q\n%s", r.stdout, r.stderr)
	}
	// A link in the middle: nothing above it is reached through it.
	h.sweepVersion(2)
	h.forgetSweeps()
	r = h.must("alice", "get", "svc/token")
	if r.stdout != "t1" || !strings.Contains(r.stderr, "version 2 is retracted") || !strings.Contains(r.stderr, "anchored") || strings.Contains(r.stderr, "UNANCHORED") {
		t.Fatalf("a retracted link in the middle: %q\n%s", r.stdout, r.stderr)
	}
}

// Hosts that withhold a token in the middle of a vault's chain cannot hide
// that later ones exist: the tokens they answer above the gap verify and
// do not link, and a reader with no memory is told so (exit 3).
func TestWithheldTokensAreNotANote(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	h.put("db/password", "one")
	h.put("db/user", "two")
	h.put("db/host", "three")
	withhold := func(q *secrec.Question, outs []testhost.Output) []testhost.Output {
		if q.Class.Name == "vault-seq" && q.Members["seq"] == "2" {
			return nil
		}
		return outs
	}
	h.a.Rewrite, h.b.Rewrite = withhold, withhold
	// With no chain source nothing else says a later token exists.
	delete(h.env, "BSECRET_ASSET")
	r := h.run("alice", "", "get", "db/password")
	if r.code != exitIncomplete || r.stdout != "one" || !strings.Contains(r.stderr, "WITHHELD: 1 verified token(s) of the vault exist above seq 1") {
		t.Fatalf("a reader with no memory, a token withheld: exit %d %q\n%s", r.code, r.stdout, r.stderr)
	}
	if r := h.run("carol", "", "audit", "-free"); r.code != exitIncomplete || !strings.Contains(r.stderr, "WITHHELD") {
		t.Fatalf("an audit, a token withheld: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	h.a.Rewrite, h.b.Rewrite = nil, nil
	h.env["BSECRET_ASSET"] = h.chainS.URL
	if r := h.must("alice", "get", "db/host"); r.stdout != "three" || strings.Contains(r.stderr, "WITHHELD") {
		t.Fatalf("with nothing withheld: %q\n%s", r.stdout, r.stderr)
	}
}

// A host that answers a token that does not verify is at fault, and is
// named; the read stands on what verified, and is incomplete, not refused:
// one hostile host cannot make every read of a vault fail a check.
func TestAHostAnsweringJunkDoesNotFailTheRead(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	h.put("db/password", "one")
	h.b.Rewrite = func(q *secrec.Question, outs []testhost.Output) []testhost.Output {
		if q.Class.Name == "vault" {
			return append(outs, testhost.Output{Beef: []byte{1, 2, 3}})
		}
		return outs
	}
	r := h.run("alice", "", "get", "db/password")
	if r.code != exitIncomplete || r.stdout != "one" || !strings.Contains(r.stderr, "REFUSED token") {
		t.Fatalf("one host answers junk: exit %d %q\n%s", r.code, r.stdout, r.stderr)
	}
}

// A second home of the organization learns, by sync, the versions an
// interval vault's other home published and did not list yet: its next
// version follows them, and is not a second record at a version they hold.
func TestSyncLearnsUnlistedVersions(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault("-anchor", "interval")
	h.put("svc/token", "t1")
	h.put("svc/token", "t2", "-defer")
	h.identity("org2", true, "-borg", h.borg.Home)
	if r := h.must("org2", "sync"); !strings.Contains(r.stdout, "unlisted 1 version(s)") {
		t.Fatalf("sync:\n%s\n%s", r.stdout, r.stderr)
	}
	if r := h.mustIn("org2", "t3", "put", "svc/token", "-defer"); !strings.Contains(r.stdout, "svc/token version 3") {
		t.Fatalf("put from the second home:\n%s\n%s", r.stdout, r.stderr)
	}
	if r := h.must("alice", "get", "svc/token"); r.stdout != "t3" || !strings.Contains(r.stderr, "version 3") {
		t.Fatalf("alice: %q\n%s", r.stdout, r.stderr)
	}
	// The second home lists the latest, and sweeps what came and went.
	if r := h.must("org2", "anchor"); !strings.Contains(r.stdout, "anchored 1 secret(s)") {
		t.Fatalf("anchor from the second home:\n%s\n%s", r.stdout, r.stderr)
	}
	if r := h.must("alice", "get", "svc/token"); r.stdout != "t3" || !strings.Contains(r.stderr, "anchored, current") {
		t.Fatalf("alice after the anchor: %q\n%s", r.stdout, r.stderr)
	}
}

// strayVersion publishes, as the vault's owner, a carrier of svc/token at a
// version far above anything the vault holds: a record its owner signed
// that links to nothing.
func (h *harness) strayVersion(version uint64) {
	h.t.Helper()
	ctx := context.Background()
	g, _, errb := h.global("org")
	w, err := g.openWriter(ctx)
	if err != nil {
		h.t.Fatalf("%v\n%s", err, errb)
	}
	defer w.close(ctx, g)
	v := &w.h.st.Vaults[0]
	last := &v.Versions[len(v.Versions)-1]
	old, err := transaction.NewTransactionFromHex(last.Raw)
	if err != nil {
		h.t.Fatal(err)
	}
	rec, err := secrec.CarrierRecord(*old.Outputs[0].LockingScript)
	if err != nil {
		h.t.Fatal(err)
	}
	rec.Version = version
	payload, err := rec.Encode()
	if err != nil {
		h.t.Fatal(err)
	}
	ts := w.h.st.Set(state.TreeSecret).Tree
	tree, err := w.eng.Tx(ts.Txid)
	if err != nil {
		h.t.Fatal(err)
	}
	if tree.MerklePath, err = engine.Minimal(tree.MerklePath, tree.TxID()); err != nil {
		h.t.Fatal(err)
	}
	signer := w.h.e.Signer()
	car, err := carrier.Mint(ctx, signer, signer.Originator, engine.Params(state.TreeSecret), payload, tree, ts.Count-1)
	if err != nil {
		h.t.Fatal(err)
	}
	beef, err := car.AtomicBEEF(false)
	if err != nil {
		h.t.Fatal(err)
	}
	set := &unicast.Set{Hosts: []string{h.aS.URL, h.bS.URL}, Need: 2}
	if err := set.Send(ctx, "stray", secrec.Topic(v.Crypt), beef, 2, nil).Err(); err != nil {
		h.t.Fatalf("the hosts did not take the stray carrier: %v", err)
	}
}

// A version a carrier claims never sets how far a reader walks: the
// versions above the listed one are asked for one by one, only while they
// are answered in a row.
func TestAStrayVersionIsNotWalkedTo(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault("-anchor", "interval")
	h.put("svc/token", "t1")
	h.put("svc/token", "t2", "-defer")
	h.strayVersion(1 << 40)
	before := h.a.Questions("version")
	r := h.must("alice", "get", "svc/token")
	if r.stdout != "t2" || !strings.Contains(r.stderr, "a later version exists") {
		t.Fatalf("with a stray version above: %q\n%s", r.stdout, r.stderr)
	}
	if asked := h.a.Questions("version") - before; asked > 4 {
		t.Fatalf("the reader asked the version class %d times", asked)
	}
}

// A page's cursor comes only from what verified as the vault's own: a host
// that adds another vault's carriers to its answers does not walk the
// reader through pages of its choosing.
func TestAForeignCarrierMovesNoCursor(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	one := h.vault()
	r := h.must("org", "vault", "create", h.group, "-name", "other")
	m := vaultLine.FindStringSubmatch(r.stdout)
	if m == nil {
		t.Fatalf("a second vault:\n%s", r.stdout)
	}
	other := m[1]
	h.mustIn("org", "one", "-vault", one, "put", "db/password")
	otherID, _ := vread.Hex32(other)
	// The other vault's carriers, by identifier.
	type foreign struct {
		id  string
		out testhost.Output
	}
	var drip []foreign
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		h.mustIn("org", "x", "-vault", other, "put", name)
		id, _ := secrec.SecretID(otherID, name)
		q, err := secrec.ParseQuery([]byte(fmt.Sprintf(`{"crypt":%q,"org":%q,"vault":%q,"secret":%q}`, h.crypt, h.env["BSECRET_ORG"], other, hex.EncodeToString(id[:]))))
		if err != nil {
			t.Fatal(err)
		}
		outs, err := h.a.Answer(q)
		if err != nil || len(outs) != 1 {
			t.Fatalf("the other vault's carrier of %s: %d %v", name, len(outs), err)
		}
		drip = append(drip, foreign{hex.EncodeToString(id[:]), outs[0]})
	}
	sort.Slice(drip, func(i, j int) bool { return drip[i].id < drip[j].id })
	// Host a adds, to every page of the first vault's set, the next of the
	// other vault's carriers past the cursor it was given.
	h.a.Rewrite = func(q *secrec.Question, outs []testhost.Output) []testhost.Output {
		if q.Members["secretsOf"] != one {
			return outs
		}
		for _, f := range drip {
			if f.id > q.Members["after"] {
				return append(outs, f.out)
			}
		}
		return outs
	}
	before := h.a.Questions("secrets") + h.a.Questions("secrets-after")
	r = h.run("alice", "", "-vault", one, "list")
	if !strings.Contains(r.stdout, "db/password  version 1") || !strings.Contains(r.stderr, "another owner or vault") {
		t.Fatalf("list: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if asked := h.a.Questions("secrets") + h.a.Questions("secrets-after") - before; asked != 2 {
		t.Fatalf("the host walked the reader through %d pages", asked)
	}
}

// The kill switch reaches every crypt: a funding tree is the identity's,
// and funds versions in every crypt the identity publishes in.
func TestKillReachesEveryCrypt(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	one := h.vault()
	h.put("db/password", "one")
	first := h.crypt
	m := cryptLine.FindStringSubmatch(h.must("org", "crypt", "new", "example").stdout)
	if m == nil {
		t.Fatal("a second crypt")
	}
	second := m[1]
	h.a.Carry(second)
	h.b.Carry(second)
	r := h.must("org", "-crypt", second, "vault", "create", h.group, "-name", "other")
	other := vaultLine.FindStringSubmatch(r.stdout)[1]
	h.mustIn("org", "two", "-crypt", second, "-vault", other, "put", "api/token")
	if r := h.must("alice", "-crypt", second, "-vault", other, "get", "api/token"); r.stdout != "two" {
		t.Fatalf("alice in the second crypt: %q\n%s", r.stdout, r.stderr)
	}
	r = h.must("org", "kill", "-confirm", "KILL", "-yes")
	if !strings.Contains(r.stdout, "killed  ") {
		t.Fatalf("kill:\n%s\n%s", r.stdout, r.stderr)
	}
	// The hosts of both crypts hold the sweep: neither answers a carrier.
	h.want(h.run("alice", "", "-crypt", first, "-vault", one, "get", "db/password"), exitIncomplete, "no host answers its carrier")
	h.want(h.run("alice", "", "-crypt", second, "-vault", other, "get", "api/token"), exitIncomplete, "no host answers its carrier")
}

// An output of a tree that another instance of the tooling already swept
// does not make the kill switch's sweep of the rest fail for good: it is
// left out, and the transaction that spends it is taken as its sweep.
func TestKillPassesOverASpentOutput(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	h.put("db/password", "one")
	h.put("api/token", "tok")
	copyHome(t, filepath.Join(h.dir, "org"), filepath.Join(h.dir, "org2"))
	h.sweepVersionAs("org2", 1)
	r := h.must("org", "kill", "-confirm", "KILL", "-yes")
	if !strings.Contains(r.stdout, "killed  ") || !strings.Contains(r.stderr, "already spent by") || !strings.Contains(r.stderr, "taken as their sweep") {
		t.Fatalf("kill with an output already swept:\n%s\n%s", r.stdout, r.stderr)
	}
	h.want(h.run("alice", "", "get", "api/token"), exitIncomplete, "no host answers its carrier")
	if r := h.must("org", "kill", "-confirm", "KILL"); !strings.Contains(r.stdout, "0 tree(s) to sweep") {
		t.Fatalf("after the kill:\n%s", r.stdout)
	}
}

// Work an earlier command left unfinished does not stop the kill switch.
func TestKillIsNotBlockedByOldWork(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	h.put("db/password", "one")
	carrier := func(tx *transaction.Transaction) bool { return tx.LockTime != 0 }
	h.a.Drop, h.b.Drop = carrier, carrier
	h.want(h.run("org", "two", "put", "db/password"), exitUsage, "it is persisted")
	r := h.must("org", "kill", "-confirm", "KILL", "-yes")
	if !strings.Contains(r.stdout, "killed  ") || !strings.Contains(r.stderr, "is left for the next command") {
		t.Fatalf("kill behind an object no host takes:\n%s\n%s", r.stdout, r.stderr)
	}
	h.want(h.run("alice", "", "get", "db/password"), exitIncomplete, "no host answers its carrier")
}

// tipOf is the txid of the latest token of a vault, as its owner shows it.
func (h *harness) tipOf(vault string) string {
	h.t.Helper()
	tip := ""
	for _, l := range strings.Split(h.must("org", "-vault", vault, "vault", "show").stdout, "\n") {
		if strings.HasPrefix(l, "token   seq ") {
			tip = strings.Fields(l)[3]
		}
	}
	if tip == "" {
		h.t.Fatal("vault show printed no token")
	}
	return tip
}

// A transition of one vault that was beaten to the chain does not keep the
// rest of what the home owes from being finished: a token of another vault
// that is mined and not yet published is published by the same run.
func TestALostTransitionDoesNotStopOtherWork(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	one := h.vault()
	other := vaultLine.FindStringSubmatch(h.must("org", "vault", "create", h.group, "-name", "other").stdout)[1]
	h.mustIn("org", "one", "-vault", one, "put", "db/password")
	h.mustIn("org", "tok", "-vault", other, "put", "api/token")
	// A second home of the organization, with coin and funding trees of
	// its own, caught up by sync.
	h.identity("org2", true, "-borg", h.borg.Home)
	h.must("org2", "sync")
	tipA, tipB := h.tipOf(one), h.tipOf(other)
	// The first home's transition of the first vault is persisted and not
	// taken by the node; the second home's then takes the vault's tip.
	h.chain.Refuse = func(tx *transaction.Transaction) string {
		for _, in := range tx.Inputs {
			if in.SourceTXID != nil && in.SourceTXID.String() == tipA {
				return "txn-mempool-conflict"
			}
		}
		return ""
	}
	h.want(h.run("org", "ours", "-vault", one, "put", "db/password"), exitUsage, "it is persisted; the next command sends it again")
	h.chain.Refuse = nil
	h.mustIn("org2", "theirs", "-vault", one, "put", "db/password")
	// The second vault's latest token is mined, and no host holds it: the
	// home owes it.
	path := filepath.Join(h.dir, "org", state.File)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]any
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	toks := st["vaults"].([]any)[1].(map[string]any)["tokens"].([]any)
	delete(toks[len(toks)-1].(map[string]any), "published")
	out, _ := json.Marshal(st)
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	h.a.Forget(tipB)
	h.b.Forget(tipB)
	r := h.run("org", "", "sync")
	if !strings.Contains(r.stderr, "lost: its predecessor is spent by") {
		t.Fatalf("the lost transition: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if !h.a.Holds(tipB) || !h.b.Holds(tipB) {
		t.Fatalf("the token the home owed was not published by the run that found a transition lost:\n%s\n%s", r.stdout, r.stderr)
	}
}

// What a command that asks several priced questions pays is bounded in
// all, whatever a host's pages and prices add up to.
func TestABudgetBoundsEveryPage(t *testing.T) {
	b := &budget{per: 20, total: 50}
	for i, want := range []uint64{20, 20, 10} {
		got, err := b.next()
		if err != nil || got != want {
			t.Fatalf("question %d may be paid %d, want %d: %v", i, got, want, err)
		}
		b.paid(got)
	}
	if _, err := b.next(); err == nil || !strings.Contains(err.Error(), "has paid 50 sat") {
		t.Fatalf("past the budget: %v", err)
	}
}

// The audit's budget bounds its first page too, and nothing is paid over
// it.
func TestAnAuditOverItsBudgetPaysNothing(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	h.put("db/password", "one")
	h.identity("payee", false)
	h.startPaid("payee", map[string]uint64{"audit": 20})
	h.identity("auditor", true)
	r := h.run("auditor", "", "audit", "-budget", "10")
	if r.code != exitUsage || !strings.Contains(r.stderr, "more than the 10 this command may pay (what is left of -budget)") || strings.Contains(r.stdout, "paid ") {
		t.Fatalf("an audit whose page costs more than its budget: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	// A price over what one question may cost names that flag.
	r = h.run("auditor", "", "audit", "-max-sats", "10")
	if r.code != exitUsage || !strings.Contains(r.stderr, "more than the 10 this command may pay (-max-sats)") || strings.Contains(r.stdout, "paid ") {
		t.Fatalf("an audit whose page costs more than -max-sats: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if r := h.must("auditor", "audit", "-budget", "20"); !strings.Contains(r.stdout, "paid 20 sat") || !strings.Contains(r.stdout, "audit   OK") {
		t.Fatalf("an audit within its budget:\n%s\n%s", r.stdout, r.stderr)
	}
	// With -json standard output is the report alone: a program reads it.
	r = h.must("auditor", "audit", "-json")
	var rep struct {
		OK     bool `json:"ok"`
		Tokens []struct {
			Seq uint64 `json:"seq"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil || !rep.OK || len(rep.Tokens) == 0 || !strings.Contains(r.stderr, "paid 20 sat") {
		t.Fatalf("a paid audit -json: %v\n%s\n%s", err, r.stdout, r.stderr)
	}
}

// A coin a run took from the pool and never recorded a spend of (the run
// stopped in between) is found by the next command and put back, when the
// node shows it unspent.
func TestACoinARunTookAndNeverSpentGoesBack(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	h.put("db/password", "one")
	// The home as a run that stopped left it: the state records the pool
	// with a coin, and the pool's own file no longer holds it.
	statePath := filepath.Join(h.dir, "org", state.File)
	poolPath := filepath.Join(h.dir, "org", "wallet.json")
	var pool struct {
		Outputs []json.RawMessage `json:"outputs"`
	}
	raw, err := os.ReadFile(poolPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &pool); err != nil || len(pool.Outputs) < 2 {
		t.Fatalf("the pool: %d coins, %v", len(pool.Outputs), err)
	}
	var st map[string]any
	raw, _ = os.ReadFile(statePath)
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	st["taking"] = pool.Outputs
	out, _ := json.Marshal(st)
	if err := os.WriteFile(statePath, out, 0o600); err != nil {
		t.Fatal(err)
	}
	before := len(pool.Outputs)
	pool.Outputs = pool.Outputs[1:]
	out, _ = json.Marshal(pool)
	if err := os.WriteFile(poolPath, out, 0o600); err != nil {
		t.Fatal(err)
	}
	r := h.put("db/password", "two")
	if !strings.Contains(r.stderr, "is back in the pool: a run stopped between taking it and recording what spent it") {
		t.Fatalf("the next command:\n%s\n%s", r.stdout, r.stderr)
	}
	raw, _ = os.ReadFile(poolPath)
	if err := json.Unmarshal(raw, &pool); err != nil || len(pool.Outputs) < before {
		t.Fatalf("the pool after: %d coins, %d before the run that stopped, %v", len(pool.Outputs), before, err)
	}
	// A command that ended leaves nothing recorded as being taken.
	raw, _ = os.ReadFile(statePath)
	if strings.Contains(string(raw), `"taking"`) {
		t.Fatal("the journal outlived the command")
	}
}

// A payment is recorded in the home before it is sent: when it reaches the
// host, the payer's state already holds it.
func TestAPaymentIsRecordedBeforeItIsSent(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	h.put("db/password", "one")
	h.identity("payee", false)
	h.startPaid("payee", map[string]uint64{"audit": 20})
	h.identity("auditor", true)
	recorded := -1
	h.paid.OnPayment = func() {
		raw, err := os.ReadFile(filepath.Join(h.dir, "auditor", state.File))
		if err != nil {
			recorded = 0
			return
		}
		var st struct {
			Payments []json.RawMessage `json:"payments"`
		}
		_ = json.Unmarshal(raw, &st)
		recorded = len(st.Payments)
	}
	if r := h.must("auditor", "audit"); !strings.Contains(r.stdout, "paid 20 sat") {
		t.Fatalf("audit:\n%s\n%s", r.stdout, r.stderr)
	}
	if recorded != 1 {
		t.Fatalf("when the payment reached the host the payer's home recorded %d payment(s)", recorded)
	}
}

// namedVault creates a vault of the organization under a display name this
// command would not write, as tooling that checks only the record's rule
// would, and returns its identifier.
func (h *harness) namedVault(group, name string) (string, error) {
	h.t.Helper()
	ctx := context.Background()
	g, _, errb := h.global("org")
	w, err := g.openWriter(ctx)
	if err != nil {
		h.t.Fatalf("%v\n%s", err, errb)
	}
	defer w.close(ctx, g)
	gid, err := reader.ParseGroup(group)
	if err != nil {
		h.t.Fatal(err)
	}
	v, err := w.eng.CreateVault(ctx, h.crypt, name, h.borg.Hall, gid, []string{"confidential", "internal", "restricted"}, secrec.AnchorVersion)
	if err != nil {
		return "", err
	}
	return v.ID, nil
}

// A vault's display name is its owner's text. The record refuses a line
// break and every control character (spec section 3), so no tooling can
// sign a name that writes a line of its own in a report. What the record
// allows and a terminal acts on all the same (a bidirectional override)
// reaches no terminal, in a JSON report either.
func TestAHostileDisplayNameForgesNoLine(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	// This tooling refuses to write such a name.
	h.want(h.run("org", "", "vault", "create", h.group, "-name", "ops\naudit   OK"), exitUsage, "a display name is one line of plain text")
	h.want(h.run("org", "", "vault", "create", h.group, "-name", "ops \u202eforged"), exitUsage, "a display name is one line of plain text")
	// Another tooling cannot write a line break or a control character
	// either: the record's own rule refuses it before anything is signed.
	for _, name := range []string{"ops\naudit   OK: forged", "ops\r\ntoken   seq 9", "ops\u0085vault   x", "ops\x1b[2J", "ops\u2028audit"} {
		if _, err := h.namedVault(h.group, name); err == nil || secrec.Reason(err) != "name" {
			t.Fatalf("a vault named %q: %v, want the record refused (name)", name, err)
		}
	}
	// It can write what the record allows: a bidirectional override.
	name := "ops \u202eforged"
	id, err := h.namedVault(h.group, name)
	if err != nil {
		t.Fatal(err)
	}
	h.mustIn("org", "one", "-vault", id, "put", "db/password")
	for _, args := range [][]string{
		{"-vault", id, "vault", "show"}, {"vault", "list"}, {"-vault", id, "audit", "-free"},
		{"-vault", id, "get", "db/password", "-show"}, {"-vault", id, "due"},
	} {
		r := h.run("alice", "", args...)
		if strings.ContainsAny(r.stdout+r.stderr, "\u202e") {
			t.Fatalf("%v: the name's override reached the terminal:\n%s\n%s", args, r.stdout, r.stderr)
		}
	}
	r := h.must("alice", "-vault", id, "audit", "-free", "-json")
	if strings.ContainsAny(r.stdout, "\u202e") {
		t.Fatalf("the JSON report carries the name's override raw:\n%s", r.stdout)
	}
	var rep auditReport
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil || rep.Name != name {
		t.Fatalf("the JSON report does not decode to the name: %q %v", rep.Name, err)
	}
}

// A sweep the network refused is a refusal (exit 1), from every command
// that sweeps.
func TestARefusedSweepIsARefusal(t *testing.T) {
	var ee *exitError
	if err := werr(&engine.SweepRefusedError{Txid: "aa", Why: "spent"}); !errors.As(err, &ee) || ee.code != exitRefused {
		t.Fatalf("a refused sweep: %v", err)
	}
}

// A reader whose home is in use does not read on without it: it would be
// reading with no memory of what it verified before.
func TestAReaderWaitsForItsHome(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	h.put("db/password", "one")
	unlock, err := homelock.Lock(context.Background(), filepath.Join(h.dir, "alice"), homelock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"get", "db/password"}, {"list"}} {
		r := h.run("alice", "", args...)
		if r.code != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, "another bsecret command is using the home") {
			t.Fatalf("%v with the reader's home in use: exit %d %q\n%s", args, r.code, r.stdout, r.stderr)
		}
	}
	unlock()
	if r := h.must("alice", "get", "db/password"); r.stdout != "one" {
		t.Fatalf("alice: %q", r.stdout)
	}
	// A reader with no home at all reads, and remembers nothing.
	env := map[string]string{}
	for k, v := range h.env {
		env[k] = v
	}
	env["BSECRET_HOME"] = filepath.Join(h.dir, "nobody")
	if r := bare(t, env, "vault", "show"); r.code != exitOK {
		t.Fatalf("a reader with no home: exit %d\n%s", r.code, r.stderr)
	}
}

// The usage text names only flags that exist.
func TestUsageNamesNoMissingFlag(t *testing.T) {
	r := bare(t, map[string]string{}, "-h")
	if strings.Contains(r.stdout+r.stderr, "-pay ") || !strings.Contains(r.stdout+r.stderr, "-budget bounds") {
		t.Fatalf("the usage text:\n%s%s", r.stdout, r.stderr)
	}
}

// A value is reported current only while the group's latest token, as the
// hall's hosts answer it, is unspent per the node: hosts that withhold a
// removal do not get an exposed value read as current.
func TestAWithheldRemovalIsNotCurrent(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	h.put("db/password", "one")
	if r := h.must("alice", "get", "db/password"); !strings.Contains(r.stderr, "anchored, current") {
		t.Fatalf("before the removal:\n%s", r.stderr)
	}
	if err := h.borg.Remove(h.group, h.keys["bob"]); err != nil {
		t.Fatal(err)
	}
	removal := h.borg.LatestToken(h.group)
	h.a.ForgetHall(removal)
	h.b.ForgetHall(removal)
	r := h.must("alice", "get", "db/password")
	if strings.Contains(r.stderr, "anchored, current") || !strings.Contains(r.stderr, "not known to be current") || !strings.Contains(r.stderr, "the group may have removed a member since") {
		t.Fatalf("with the removal withheld:\n%s", r.stderr)
	}
	r = h.run("alice", "", "get", "db/password", "-strict")
	if r.code != exitIncomplete || r.stdout != "" {
		t.Fatalf("-strict with the removal withheld: exit %d %q\n%s", r.code, r.stdout, r.stderr)
	}
}

// A home remembers the latest token of the vault's group it verified, as
// it remembers the vault's. Hosts of the hall that then answer the group
// without its latest token, the removal, answer a group in which the
// removed member still is one and every token of which verifies: a reader
// and a writer that saw the removal refuse it (rollback), where a reader
// that never did has only the node's word that the token answered is
// spent.
func TestAGroupRolledBackIsRefused(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	h.put("db/password", "one")
	if err := h.borg.Remove(h.group, h.keys["bob"]); err != nil {
		t.Fatal(err)
	}
	h.must("org", "rotate", "-same-all")
	if r := h.must("alice", "get", "db/password"); r.stdout != "one" || !strings.Contains(r.stderr, "settled at epoch 1") {
		t.Fatalf("alice after the rotation: %q\n%s", r.stdout, r.stderr)
	}
	removal := h.borg.LatestToken(h.group)
	h.a.ForgetHall(removal)
	h.b.ForgetHall(removal)
	// The reader that verified the removal refuses the older group, and
	// writes no value.
	r := h.run("alice", "", "get", "db/password")
	h.want(r, exitRefused, "rollback")
	if r.stdout != "" || !strings.Contains(r.stderr, "an older state of the group") {
		t.Fatalf("a group rolled back: %q\n%s", r.stdout, r.stderr)
	}
	h.want(h.run("alice", "", "list"), exitRefused, "rollback")
	// So does the writer, before it builds anything.
	r = h.run("org", "two", "put", "db/password")
	h.want(r, exitRefused, "rollback")
	// Nothing was forgotten: the node says the removal is mined.
	h.want(h.run("alice", "", "get", "db/password"), exitRefused, "rollback")
}

// A home whose one coin paid for its chain tree holds only the tree's own
// change, and a first token spends exactly one output of its chain tree:
// every host refuses a second input from it (token-input). The fee is then
// paid from a payment to the home's own fund key, mined first, so the
// first token is one every host admits and the vault exists.
func TestAFirstTokenNeverSpendsItsTreesChange(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	borg, err := testhost.NewBorg(filepath.Join(h.dir, "borg-org"), h.chainS.URL, h.a, h.b)
	if err != nil {
		t.Fatal(err)
	}
	h.borg = borg
	org := h.identity("org", false, "-borg", borg.Home)
	h.must("org", "fund", "-blocks", "1")
	// The blocks that mature the owner's one coin pay another home, so
	// the owner holds one coin and no more.
	h.identity("miner", false)
	h.must("miner", "fund", "-blocks", "100")
	r := h.must("org", "crypt", "new", "example")
	h.crypt = cryptLine.FindStringSubmatch(r.stdout)[1]
	h.a.Carry(h.crypt)
	h.b.Carry(h.crypt)
	h.env["BSECRET_CRYPT"], h.env["BSECRET_HALL"], h.env["BSECRET_ORG"] = h.crypt, borg.Hall, org
	h.identity("alice", false)
	if h.group, err = borg.CreateGroup("engineering", h.keys["alice"]); err != nil {
		t.Fatal(err)
	}
	r = h.must("org", "vault", "create", h.group, "-name", "ops")
	vm := vaultLine.FindStringSubmatch(r.stdout)
	if vm == nil || !strings.Contains(r.stderr, "first paid to this home's own fund key") {
		t.Fatalf("vault create from one coin:\n%s\n%s", r.stdout, r.stderr)
	}
	st, err := state.Load(filepath.Join(h.dir, "org"), org)
	if err != nil {
		t.Fatal(err)
	}
	v := st.VaultByID(vm[1])
	if v == nil || len(v.Tokens) != 1 {
		t.Fatal("the home holds no first token")
	}
	tok := v.Tokens[0]
	tx, err := transaction.NewTransactionFromHex(tok.RawHex)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, in := range tx.Inputs {
		if in.SourceTXID != nil && in.SourceTXID.String() == tok.Parent {
			n++
		}
	}
	if n != 1 || len(tx.Inputs) != 2 {
		t.Fatalf("the first token spends %d of its chain tree's outputs among %d inputs, want 1 of 2", n, len(tx.Inputs))
	}
	if !h.a.Holds(tok.Txid) || !h.b.Holds(tok.Txid) {
		t.Fatal("a host does not hold the first token")
	}
	h.put("db/password", "one")
	if r := h.must("alice", "get", "db/password"); r.stdout != "one" || !strings.Contains(r.stderr, "anchored, current") {
		t.Fatalf("alice: %q\n%s", r.stdout, r.stderr)
	}
	// A second vault of the same home pays its fee from a coin it holds by
	// now, and moves nothing.
	r = h.must("org", "vault", "create", h.group, "-name", "more")
	if strings.Contains(r.stderr, "own fund key") {
		t.Fatalf("a second vault moved a coin again:\n%s", r.stderr)
	}
}

// A funding tree minted ahead takes a coin when it is minted, and gives its
// change back only once the mint is collected. A home with one coin has
// none in between, and the token that lists the version just published
// needs a fee: the mint is collected and its change waited for, so the put
// that leaves the tree low finishes like any other. Before, it stopped at
// an empty wallet with a version published and never listed.
func TestATreeMintedAheadDoesNotEmptyTheWallet(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	borg, err := testhost.NewBorg(filepath.Join(h.dir, "borg-org"), h.chainS.URL, h.a, h.b)
	if err != nil {
		t.Fatal(err)
	}
	h.borg = borg
	org := h.identity("org", false, "-borg", borg.Home)
	h.must("org", "fund", "-blocks", "1")
	h.identity("miner", false)
	h.must("miner", "fund", "-blocks", "100")
	r := h.must("org", "crypt", "new", "example")
	h.crypt = cryptLine.FindStringSubmatch(r.stdout)[1]
	h.a.Carry(h.crypt)
	h.b.Carry(h.crypt)
	h.env["BSECRET_CRYPT"], h.env["BSECRET_HALL"], h.env["BSECRET_ORG"] = h.crypt, borg.Hall, org
	h.identity("alice", false)
	if h.group, err = borg.CreateGroup("engineering", h.keys["alice"]); err != nil {
		t.Fatal(err)
	}
	h.must("org", "vault", "create", h.group, "-name", "ops")
	// The home is left with exactly one coin, as one that has spent the
	// others is.
	g, _, _ := h.global("org")
	hm, err := g.openHome()
	if err != nil {
		t.Fatal(err)
	}
	for hm.e.Pool.Count() > 1 {
		if _, err := hm.e.Pool.Take(1 << 30); err != nil {
			t.Fatal(err)
		}
	}
	hm.close()
	// A tree of 8 is minted ahead once 4 outputs or fewer are left: the
	// fourth put's carrier triggers the mint, and its token needs a fee.
	ahead := false
	for i, name := range []string{"a/one", "a/two", "a/three", "a/four", "a/five", "a/six"} {
		r := h.put(name, "v")
		if !strings.Contains(r.stdout, fmt.Sprintf("token   seq %d ", i+1)) {
			t.Fatalf("put %s:\n%s\n%s", name, r.stdout, r.stderr)
		}
		ahead = ahead || strings.Contains(r.stderr, "so the next is minted ahead")
	}
	if !ahead {
		t.Fatal("no tree was minted ahead: the test did not reach the case")
	}
	if r := h.must("alice", "get", "a/six"); r.stdout != "v" || !strings.Contains(r.stderr, "anchored, current") {
		t.Fatalf("alice: %q\n%s", r.stdout, r.stderr)
	}
	if r := h.must("org", "doctor"); strings.Contains(r.stdout, "outbox      ") || strings.Contains(r.stdout, "unlisted    ") {
		t.Fatalf("the home owes something:\n%s", r.stdout)
	}
}

// A member whose wrap of the epoch's key no host of the hall answers was
// refused nothing: the read is incomplete (exit 3), not undecryptable. A
// host of the hall that answers a wrap that does not verify is named. A key
// that was never a member of the epoch holds no key to try, and is told so
// (exit 1).
func TestAMemberWhoseWrapNoHostAnswers(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	h.put("db/password", "one")
	if r := h.must("alice", "get", "db/password"); r.stdout != "one" {
		t.Fatalf("alice: %q\n%s", r.stdout, r.stderr)
	}
	wraps := func(q *borgrec.Question) bool { return q.Class.Name == "wrap" || q.Class.Name == "wraps" }
	// Both hosts withhold every wrap.
	withhold := func(q *borgrec.Question, outs []testhost.Output) []testhost.Output {
		if wraps(q) {
			return nil
		}
		return outs
	}
	h.a.RewriteBorg, h.b.RewriteBorg = withhold, withhold
	r := h.run("alice", "", "get", "db/password")
	if r.code != exitIncomplete || r.stdout != "" || !strings.Contains(r.stderr, "this key was a member of epoch 0 by the group's own chain, and no host of the hall answers a wrap") ||
		strings.Contains(r.stderr, "undecryptable") {
		t.Fatalf("a member whose wrap is withheld: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if r := h.run("alice", "", "list"); !strings.Contains(r.stdout, "no host of the hall answers this key's wrap of its epoch") {
		t.Fatalf("list, the wrap withheld:\n%s\n%s", r.stdout, r.stderr)
	}
	// Host a serves other bytes for every wrap; host b still withholds.
	h.a.RewriteBorg = func(q *borgrec.Question, outs []testhost.Output) []testhost.Output {
		if !wraps(q) {
			return outs
		}
		lied := make([]testhost.Output, len(outs))
		for i, o := range outs {
			lied[i] = o
			lied[i].Beef = append([]byte(nil), o.Beef...)
			lied[i].Beef[len(o.Beef)*6/10] ^= 1
		}
		return lied
	}
	r = h.run("alice", "", "get", "db/password")
	if r.code != exitIncomplete || r.stdout != "" || !strings.Contains(r.stderr, "hall host "+h.aS.URL+" answered wrap carrier") ||
		!strings.Contains(r.stderr, "which does not verify") {
		t.Fatalf("a member whose wrap a host substituted: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	// One honest host of the hall is enough to read, and the host that lied
	// beside it is still named: the read is incomplete (exit 3).
	h.b.RewriteBorg = nil
	r = h.run("alice", "", "get", "db/password")
	if r.code != exitIncomplete || r.stdout != "one" || !strings.Contains(r.stderr, "hall host "+h.aS.URL+": REFUSED wrap carrier") ||
		strings.Contains(r.stderr, "hall host "+h.bS.URL) {
		t.Fatalf("alice, one hall host honest and one lying: exit %d %q\n%s", r.code, r.stdout, r.stderr)
	}
	if r := h.run("alice", "", "list"); r.code != exitIncomplete || !strings.Contains(r.stdout, "db/password") ||
		!strings.Contains(r.stderr, "hall host "+h.aS.URL+": REFUSED wrap carrier") {
		t.Fatalf("list, one hall host honest and one lying: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	// Both honest: nothing to name.
	h.a.RewriteBorg = nil
	if r := h.must("alice", "get", "db/password"); r.stdout != "one" || strings.Contains(r.stderr, "REFUSED") {
		t.Fatalf("alice, both hall hosts honest: %q\n%s", r.stdout, r.stderr)
	}
	// A key the group never named.
	h.identity("dave", false)
	h.want(h.run("dave", "", "get", "db/password"), exitRefused, "undecryptable: this key holds no key of epoch 0")
}

// A hall host that floods its answers past borg's bound (borg v0.1.7: 128
// outputs to one question, 16 tokens to one seq) is named overfull, and
// the read is incomplete (exit 3): what it answered past the bound is not
// read. What was read below the bound is used, so the value is still read,
// from it or from the honest host beside it. A flood is not a carrier that
// does not verify, and is not worded as one.
func TestAFloodingHallHostIsNamedOverfull(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	h.put("db/password", "one")
	if r := h.must("alice", "get", "db/password"); r.stdout != "one" {
		t.Fatalf("alice: %q\n%s", r.stdout, r.stderr)
	}
	flood := func(n int) func(*borgrec.Question, []testhost.Output) []testhost.Output {
		return func(q *borgrec.Question, outs []testhost.Output) []testhost.Output {
			if len(outs) == 0 {
				return outs
			}
			k := 0
			switch q.Class.Name {
			case "wrap":
				k = n
			case "group-seq":
				k = 40
			default:
				return outs
			}
			flooded := append([]testhost.Output(nil), outs...)
			for len(flooded) < k {
				flooded = append(flooded, outs[len(flooded)%len(outs)])
			}
			return flooded
		}
	}
	overfull := "hall host " + h.aS.URL + ": OVERFULL: its answer is over borg's bound"
	// Host a floods; host b is honest. The member reads, and host a is
	// named.
	h.a.RewriteBorg = flood(200)
	r := h.run("alice", "", "get", "db/password")
	if r.code != exitIncomplete || r.stdout != "one" || !strings.Contains(r.stderr, overfull) ||
		!strings.Contains(r.stderr, "over the bound of 128") || !strings.Contains(r.stderr, "over the bound of 16") ||
		strings.Contains(r.stderr, "does not verify") || strings.Contains(r.stderr, "hall host "+h.bS.URL) {
		t.Fatalf("alice, hall host a flooding: exit %d %q\n%s", r.code, r.stdout, r.stderr)
	}
	// The owner reads through its self wrap, and the group's chain is still
	// read from a flooded answer: named, incomplete.
	r = h.run("org", "", "get", "db/password")
	if r.code != exitIncomplete || r.stdout != "one" || !strings.Contains(r.stderr, overfull) {
		t.Fatalf("org, hall host a flooding: exit %d %q\n%s", r.code, r.stdout, r.stderr)
	}
	if r := h.run("alice", "", "list"); r.code != exitIncomplete || !strings.Contains(r.stdout, "db/password") || !strings.Contains(r.stderr, overfull) {
		t.Fatalf("list, hall host a flooding: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	// Both hosts flood: the member's wrap is the first of each answer, so
	// the key still opens; both are named, and the read is incomplete.
	h.b.RewriteBorg = flood(129)
	r = h.run("alice", "", "get", "db/password")
	if r.code != exitIncomplete || r.stdout != "one" || !strings.Contains(r.stderr, overfull) ||
		!strings.Contains(r.stderr, "hall host "+h.bS.URL+": OVERFULL") {
		t.Fatalf("alice, both hall hosts flooding: exit %d %q\n%s", r.code, r.stdout, r.stderr)
	}
	// A page exactly at the bound is no fault.
	h.a.RewriteBorg, h.b.RewriteBorg = flood(128), nil
	r = h.run("alice", "", "get", "db/password")
	if r.stdout != "one" || strings.Contains(r.stderr, "over the bound of 128") {
		t.Fatalf("alice, a page at the bound: exit %d %q\n%s", r.code, r.stdout, r.stderr)
	}
	// Both honest: nothing to name.
	h.a.RewriteBorg = nil
	if r := h.must("alice", "get", "db/password"); r.stdout != "one" || strings.Contains(r.stderr, "OVERFULL") {
		t.Fatalf("alice, both hall hosts honest: %q\n%s", r.stdout, r.stderr)
	}
}

// A host that substitutes bytes in a carrier it answers is named, and what
// it answered is not used: with an honest host beside it the value is read
// from that one and the read is incomplete (exit 3), never refused; alone,
// nothing is read. A host that answers another version's carrier, which
// verifies, is named the same way, and alone it fails the listing check
// (exit 1), which is the first of a reader's checks.
func TestAHostSubstitutingACarrierIsNamed(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	h.put("db/password", "one")
	flip := func(beef []byte) []byte {
		out := append([]byte(nil), beef...)
		out[len(out)-60] ^= 1
		return out
	}
	h.b.Substitute = flip
	r := h.run("alice", "", "get", "db/password")
	if r.code != exitIncomplete || r.stdout != "one" || !strings.Contains(r.stderr, "host "+h.bS.URL+": REFUSED carrier") ||
		!strings.Contains(r.stderr, "what this host answered does not verify as that carrier") || strings.Contains(r.stderr, "host "+h.aS.URL+": REFUSED") {
		t.Fatalf("one host substitutes a carrier's bytes: exit %d %q\n%s", r.code, r.stdout, r.stderr)
	}
	if r := h.run("alice", "", "list"); r.code != exitIncomplete || !strings.Contains(r.stderr, "host "+h.bS.URL+": REFUSED carrier") ||
		!strings.Contains(r.stderr, "host "+h.bS.URL+": its answer DOES NOT REPRODUCE the set's root") || !strings.Contains(r.stdout, "db/password") {
		t.Fatalf("list, one host substituting: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	h.a.Substitute = flip
	r = h.run("alice", "", "get", "db/password")
	if r.code != exitIncomplete || r.stdout != "" || !strings.Contains(r.stderr, "host "+h.aS.URL+": REFUSED carrier") ||
		!strings.Contains(r.stderr, "no host answers its carrier") {
		t.Fatalf("every host substitutes: exit %d %q\n%s", r.code, r.stdout, r.stderr)
	}
	h.a.Substitute, h.b.Substitute = nil, nil
	// Host b answers version 1's carrier where the vault lists version 2.
	var mu sync.Mutex
	var old []testhost.Output
	h.b.Rewrite = func(q *secrec.Question, outs []testhost.Output) []testhost.Output {
		if q.Class.Name != "secret" {
			return outs
		}
		mu.Lock()
		defer mu.Unlock()
		if old == nil {
			old = outs
		}
		return old
	}
	h.must("alice", "get", "db/password")
	h.put("db/password", "two")
	r = h.run("alice", "", "get", "db/password")
	if r.code != exitIncomplete || r.stdout != "two" || !strings.Contains(r.stderr, "host "+h.bS.URL+": answered a carrier that is not the version the vault lists") {
		t.Fatalf("one host answers the version before: exit %d %q\n%s", r.code, r.stdout, r.stderr)
	}
	h.a.Rewrite = h.b.Rewrite
	r = h.run("alice", "", "get", "db/password")
	if r.code != exitRefused || r.stdout != "" || !strings.Contains(r.stderr, "listing: the set holds version 2 of the secret, and the host answered version 1") {
		t.Fatalf("every host answers the version before: exit %d %q\n%s", r.code, r.stdout, r.stderr)
	}
}

// A trail of more pages than the budget pays for: the pages before are
// paid, the command stops at the page it may not pay, says the trail is
// not complete and that what it paid is spent, and exits 2. A budget that
// covers every page reads the whole trail, one payment a page. A page of
// the audit class is 64 tokens, so the vault is taken to 65.
func TestABudgetRunsOutBetweenPages(t *testing.T) {
	if testing.Short() || raceDetector {
		// The stand-in hosts fold the whole chain again after every
		// admission, which the race detector makes too slow for a chain
		// of 65 tokens: make go-test runs this test once without it.
		t.Skip("64 versions of a secret: run without -race and without -short")
	}
	t.Parallel()
	h := newHarness(t)
	h.vault()
	for i := 1; i <= limits.TokenPage; i++ {
		h.put("db/password", fmt.Sprintf("value %d", i))
	}
	h.identity("payee", false)
	h.startPaid("payee", map[string]uint64{"audit": 20, "audit-after": 20})
	h.identity("auditor", true)
	paid := func(r result) int { return strings.Count(r.stdout, "paid 20 sat to ") }
	r := h.run("auditor", "", "audit", "-budget", "20")
	if r.code != exitUsage || paid(r) != 1 || strings.Contains(r.stdout, "audit   OK") ||
		!strings.Contains(r.stderr, "this command has paid 20 sat, its budget (-budget): it pays for no further question; the trail is not complete") {
		t.Fatalf("a budget of one page against a trail of two: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	r = h.run("auditor", "", "audit", "-budget", "30")
	if r.code != exitUsage || paid(r) != 1 || strings.Contains(r.stdout, "audit   OK") ||
		!strings.Contains(r.stderr, "more than the 10 this command may pay (what is left of -budget)") ||
		!strings.Contains(r.stderr, "the trail is not complete, and the 20 sat paid for the page(s) before are spent") {
		t.Fatalf("a budget of a page and a half: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	r = h.must("auditor", "audit", "-budget", "40")
	if paid(r) != 2 || !strings.Contains(r.stdout, " for audit-after,") || !strings.Contains(r.stdout, fmt.Sprintf("audit   OK: %d token(s)", limits.TokenPage+1)) {
		t.Fatalf("a budget of two pages:\n%s\n%s", r.stdout, r.stderr)
	}
}

// TestHomeLease: a home leased to another host is refused, naming that host
// and -take-lease; -take-lease moves the lease here; a lease taken under
// -host-id is that identity's alone.
func TestHomeLease(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	h.put("db/password", "one")
	home := filepath.Join(h.dir, "alice")
	other := `{"v":1,"host":"other.example","since":"2026-01-01T00:00:00Z"}` + "\n"
	if err := os.WriteFile(filepath.Join(home, homelock.LeaseFile), []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	h.want(h.run("alice", "", "get", "db/password"), exitUsage, `leased to the host "other.example"`)
	h.want(h.run("alice", "", "get", "db/password"), exitUsage, "-take-lease")
	h.must("alice", "-take-lease", "get", "db/password")
	if l, err := homelock.ReadLease(home); err != nil || l.Host == "other.example" {
		t.Fatalf("lease after -take-lease: %+v %v", l, err)
	}
	h.must("alice", "get", "db/password")

	h.must("alice", "-take-lease", "-host-id", "instance-a", "get", "db/password")
	h.must("alice", "-host-id", "instance-a", "get", "db/password")
	h.want(h.run("alice", "", "get", "db/password"), exitUsage, "-take-lease")
	h.want(h.run("alice", "", "-host-id", "instance-b", "get", "db/password"), exitUsage, "-take-lease")
	h.env["BSECRET_HOST_ID"] = "instance-a"
	h.must("alice", "get", "db/password")
}

// TestHostIDNotInTheHome: a host_id in the home's own config file is
// refused, naming the variable and the flag; the same key in a config file
// outside the home, or in the environment, is taken.
func TestHostIDNotInTheHome(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	h.put("db/password", "one")
	home := filepath.Join(h.dir, "alice")
	if err := os.WriteFile(filepath.Join(home, "config"), []byte("host_id = instance-a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := h.run("alice", "", "get", "db/password")
	for _, want := range []string{"host_id is set in", "inside the home", "BSECRET_HOST_ID", "-host-id"} {
		if r.code != exitUsage || !strings.Contains(r.stderr, want) {
			t.Fatalf("host_id in the home's config: exit %d, want %q\n%s", r.code, want, r.stderr)
		}
	}
	// The environment or the flag overrides the file, so the file's value
	// is not the one used, and the command goes on.
	h.env["BSECRET_HOST_ID"] = "instance-a"
	h.must("alice", "-take-lease", "get", "db/password")
	delete(h.env, "BSECRET_HOST_ID")
	h.must("alice", "-host-id", "instance-a", "get", "db/password")
	h.want(h.run("alice", "", "get", "db/password"), exitUsage, "inside the home")
	if err := os.Remove(filepath.Join(home, "config")); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(outside, []byte("host_id = instance-a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.must("alice", "-config", outside, "get", "db/password")
}

// TestEnrollRequestAndInitTakeTheLock: enroll request writes into the home
// and init -from copies a key into it, so each is refused while another
// command holds the home, before it writes anything.
func TestEnrollRequestAndInitTakeTheLock(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	home := filepath.Join(h.dir, "alice")
	unlock, err := homelock.Lock(context.Background(), home, homelock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	h.want(h.run("alice", "", "enroll", "request"), exitUsage, "another bsecret command is using the home")
	if _, err := os.Stat(filepath.Join(home, enrollFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("enroll request wrote %s while the home was held: %v", enrollFile, err)
	}
	// enroll wait opens the wallet, which may rename a pool file, so it is
	// refused on a held home too.
	if err := os.WriteFile(filepath.Join(home, enrollFile), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.want(h.run("alice", "", "enroll", "wait", "-timeout", "0"), exitUsage, "another bsecret command is using the home")
	if err := os.Remove(filepath.Join(home, enrollFile)); err != nil {
		t.Fatal(err)
	}
	unlock()

	// No home: the answer every command that needs one gives, and nothing
	// is made.
	h.want(h.run("nobody", "", "enroll", "request"), exitUsage, "run `bsecret init`")
	if _, err := os.Stat(filepath.Join(h.dir, "nobody")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("enroll request with no home made %s: %v", filepath.Join(h.dir, "nobody"), err)
	}

	fresh := filepath.Join(h.dir, "fresh")
	if err := os.MkdirAll(fresh, 0o700); err != nil {
		t.Fatal(err)
	}
	unlock, err = homelock.Lock(context.Background(), fresh, homelock.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	h.want(h.run("fresh", "", "init", "-from", filepath.Join(home, "identity.json")), exitUsage, "another bsecret command is using the home")
	if _, err := os.Stat(filepath.Join(fresh, "identity.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("init -from copied the identity while the home was held: %v", err)
	}
}
