package testhost

import (
	"context"
	"errors"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/borg/borgrec"
	"github.com/lightwebinc/borg/enforce"
	"github.com/lightwebinc/borg/reader"

	"github.com/lightwebinc/bsecret/internal/vread"
)

type member struct {
	k *ec.PrivateKey
	w wallet.Interface
}

func newMember(t *testing.T, b *Borg, name string) member {
	t.Helper()
	k, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	w, err := wallet.NewCompletedProtoWallet(k)
	if err != nil {
		t.Fatal(err)
	}
	b.Member(name, k)
	return member{k, w}
}

func (m member) pub() []byte { return m.k.PubKey().Compressed() }

func groups(b *Borg) *vread.Groups {
	return &vread.Groups{Bases: b.URLs(), Spends: b.Spends(), Headers: b.Headers()}
}

// The stand-in governor makes what borg's own reader accepts, over HTTP
// through hostclient: a group line it verifies, epochs dated, wraps a
// member opens by borg's checks, and a release the governor's strict
// enforce allows only to a member the policy binds.
func TestBorgStandInSatisfiesBorgsReader(t *testing.T) {
	ctx := context.Background()
	b := NewBorg("standin")
	defer b.Close()
	alice, bob := newMember(t, b, "alice"), newMember(t, b, "bob")
	gid, err := b.CreateGroup("engineering", alice.pub(), bob.pub())
	if err != nil {
		t.Fatal(err)
	}
	id, err := vread.ParseGroup(gid)
	if err != nil {
		t.Fatal(err)
	}
	gs := groups(b)
	g, err := vread.ReadGroup(ctx, gs, b.Hall, b.Origin(), id)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Epochs) != 1 || len(g.Members) != 2 || g.Name != "engineering" || g.Epochs[0].Height == 0 {
		t.Fatalf("group: %d epochs %+v, %d members, name %q", len(g.Epochs), g.Epochs, len(g.Members), g.Name)
	}
	if err := vread.GroupFresh(ctx, gs, g); err != nil {
		t.Fatalf("fresh: %v", err)
	}
	v, err := vread.Release(ctx, gs, b.Hall, b.Origin(), bob.w, bob.pub(), "db/password")
	if err != nil || !v.Allow {
		t.Fatalf("bob, a member, is not released to: %+v %v", v, err)
	}
	if rc, err := borgrec.VerifyReceipt(v.Record, v.Signature); err != nil || !rc.Allow || rc.Permission != "bsecret/release/db/password" {
		t.Fatalf("receipt: %+v %v", rc, err)
	}
	k0, err := vread.OpenEpoch(ctx, bob.w, bob.pub(), g, 0)
	if err != nil {
		t.Fatal(err)
	}

	if err := b.Remove(gid, bob.pub()); err != nil {
		t.Fatal(err)
	}
	if vread.GroupFresh(ctx, gs, g) == nil {
		t.Fatal("a group read before the removal is still fresh")
	}
	g, err = vread.ReadGroup(ctx, gs, b.Hall, b.Origin(), id)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Epochs) != 2 || !g.Epochs[1].Removed || len(g.Members) != 1 || g.Epochs[1].Height <= g.Epochs[0].Height {
		t.Fatalf("after the removal: epochs %+v, %d members", g.Epochs, len(g.Members))
	}
	if eps := g.EpochsOf(bob.pub()); len(eps) != 1 || eps[0] != 0 {
		t.Fatalf("bob's epochs %v", eps)
	}
	k1, err := vread.OpenEpoch(ctx, alice.w, alice.pub(), g, 1)
	if err != nil || k1 == k0 {
		t.Fatalf("alice opens epoch 1: %v", err)
	}
	if _, err := vread.OpenEpoch(ctx, bob.w, bob.pub(), g, 1); err == nil || errors.Is(err, vread.ErrNoWrap) {
		t.Fatalf("bob, removed, opens epoch 1 or is told the hosts failed: %v", err)
	}
	if v, err := vread.Release(ctx, gs, b.Hall, b.Origin(), bob.w, bob.pub(), "db/password"); err != nil || v.Allow || v.Reason != enforce.ReasonNotHeld {
		t.Fatalf("bob, removed, is released to: %+v %v", v, err)
	}
	if missing, err := vread.WrapsMissing(ctx, g, 1); err != nil || len(missing) != 0 {
		t.Fatalf("missing %x %v", missing, err)
	}
	if v, err := vread.Release(ctx, gs, b.Hall, b.Origin(), alice.w, alice.pub(), "db/password"); err != nil || !v.Allow {
		t.Fatalf("alice: %+v %v", v, err)
	}
	if err := b.Unbind(gid); err != nil {
		t.Fatal(err)
	}
	if v, err := vread.Release(ctx, gs, b.Hall, b.Origin(), alice.w, alice.pub(), "db/password"); err != nil || v.Allow {
		t.Fatalf("alice, unbound, is released to: %+v %v", v, err)
	}
}

// A member whose wrap no host answers is told the hosts failed (ErrNoWrap),
// never that the record is wrong.
func TestBorgWithheldWrapIsNoWrap(t *testing.T) {
	ctx := context.Background()
	b := NewBorg("withheld")
	defer b.Close()
	alice := newMember(t, b, "alice")
	gid, err := b.CreateGroup("engineering", alice.pub())
	if err != nil {
		t.Fatal(err)
	}
	id, _ := vread.ParseGroup(gid)
	for _, c := range b.WrapCarriers() {
		b.W.HideCarrier(c)
	}
	b.Sync()
	g, err := vread.ReadGroup(ctx, groups(b), b.Hall, b.Origin(), id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vread.OpenEpoch(ctx, alice.w, alice.pub(), g, 0); !errors.Is(err, vread.ErrNoWrap) {
		t.Fatalf("got %v", err)
	}
}

// Hosts that withhold the step that removed a member are refused, never
// read as the older state in which that member still is one: the spend
// source names the step, so the walk does not verify without it, and the
// reader's memory holds what it saw.
func TestBorgWithheldStepRefused(t *testing.T) {
	ctx := context.Background()
	b := NewBorg("rollback")
	defer b.Close()
	alice, bob := newMember(t, b, "alice"), newMember(t, b, "bob")
	gid, err := b.CreateGroup("engineering", alice.pub(), bob.pub())
	if err != nil {
		t.Fatal(err)
	}
	id, _ := vread.ParseGroup(gid)
	mem := reader.NewMemMemory()
	gs := groups(b)
	gs.Remember(mem)
	if _, err := vread.ReadGroup(ctx, gs, b.Hall, b.Origin(), id); err != nil {
		t.Fatal(err)
	}
	if err := b.Remove(gid, bob.pub()); err != nil {
		t.Fatal(err)
	}
	if _, err := vread.ReadGroup(ctx, gs, b.Hall, b.Origin(), id); err != nil {
		t.Fatal(err)
	}
	// A fresh reader on the same memory, against hosts that withhold the
	// step that removed bob: refused, never read as the older state.
	b.W.Withhold(b.O.Tip())
	b.Sync()
	gs2 := groups(b)
	gs2.Remember(mem)
	_, err = vread.ReadGroup(ctx, gs2, b.Hall, b.Origin(), id)
	var f *vread.Failure
	if err == nil {
		t.Fatal("an older state of the group was read")
	}
	if !errors.Is(err, reader.ErrUnverified) && (!errors.As(err, &f) || f.Label != vread.LabelRollback) {
		t.Fatalf("not a rollback: %v", err)
	}
}

// Adding a member begins an epoch whose key is wrapped to it, and the
// governor's chain stays live.
func TestBorgAddBeginsAnEpoch(t *testing.T) {
	ctx := context.Background()
	b := NewBorg("add")
	defer b.Close()
	alice, carol := newMember(t, b, "alice"), newMember(t, b, "carol")
	gid, err := b.CreateGroup("engineering", alice.pub())
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Add(gid, carol.pub()); err != nil {
		t.Fatal(err)
	}
	id, _ := vread.ParseGroup(gid)
	g, err := vread.ReadGroup(ctx, groups(b), b.Hall, b.Origin(), id)
	if err != nil {
		t.Fatal(err)
	}
	if g.Org.Status != borgrec.StatusLive || g.Current().Epoch != 1 || len(g.Members) != 2 {
		t.Fatalf("status %s epoch %d members %d", g.Org.Status, g.Current().Epoch, len(g.Members))
	}
	if _, err := vread.OpenEpoch(ctx, carol.w, carol.pub(), g, 1); err != nil {
		t.Fatal(err)
	}
	if v, err := vread.Release(ctx, groups(b), b.Hall, b.Origin(), carol.w, carol.pub(), "x"); err != nil || !v.Allow {
		t.Fatalf("carol: %+v %v", v, err)
	}
}

// A release is held per name: a key bound to db/password alone is denied
// db/other. Strict enforce denies while the governor's next state is
// pending, though the binding still stands in the last state read: only
// strict refuses there.
func TestBorgReleaseIsPerNameAndStrict(t *testing.T) {
	ctx := context.Background()
	b := NewBorg("strict")
	defer b.Close()
	alice, bob := newMember(t, b, "alice"), newMember(t, b, "bob")
	gid, err := b.CreateGroup("ops", alice.pub(), bob.pub())
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Unbind(gid); err != nil {
		t.Fatal(err)
	}
	b.ReleaseOnly("db-reader", alice.pub(), "db/password")
	gs := groups(b)
	release := func(name string) (bool, error) {
		v, err := vread.Release(ctx, gs, b.Hall, b.Origin(), alice.w, alice.pub(), name)
		return v.Allow, err
	}
	if ok, err := release("db/password"); err != nil || !ok {
		t.Fatalf("db/password: %v %v", ok, err)
	}
	if ok, err := release("db/other"); err != nil || ok {
		t.Fatalf("db/other is released: %v %v", ok, err)
	}
	b.PendingTip()
	if ok, _ := release("db/password"); ok {
		t.Fatal("released while the governor's next state is pending")
	}
}

// A release is denied once the governor's chain has halted (borg's
// enforce denies a halted chain strict or not).
func TestBorgReleaseDeniedAfterHalt(t *testing.T) {
	ctx := context.Background()
	b2 := NewBorg("halted")
	defer b2.Close()
	carol := newMember(t, b2, "carol")
	if _, err := b2.CreateGroup("ops", carol.pub()); err != nil {
		t.Fatal(err)
	}
	if v, err := vread.Release(ctx, groups(b2), b2.Hall, b2.Origin(), carol.w, carol.pub(), "x"); err != nil || !v.Allow {
		t.Fatalf("carol before the halt: %+v %v", v, err)
	}
	b2.Halt()
	if v, _ := vread.Release(ctx, groups(b2), b2.Hall, b2.Origin(), carol.w, carol.pub(), "x"); v.Allow {
		t.Fatal("released after the governor halted")
	}
}
