// Package state is an identity's durable record in its home: the funding
// trees its carriers and vaults spend, the vaults it owns (each vault's
// chain of mined tokens and every version it published), the objects
// persisted before they are published, the sweeps it built, every content
// key commitment it ever published or listed, and, for a reader, the latest
// token of each vault it has verified.
//
// It is written before anything leaves the machine. A carrier is persisted
// with the funding output it spends marked used and its commitment
// recorded, and a transition with the record it signs, before either is
// sent, so a run that stops part way sends the same bytes again and never
// makes a second carrier on one funding output. The file is written
// atomically (a temporary file, fsync, rename, fsync of the directory) at
// mode 0600, and the home is locked while a command writes.
//
// The file holds no key: a content key is sampled, wrapped and forgotten,
// and an epoch key is opened from the group's wraps each time it is
// needed. The identity key the wallet keeps in the same directory opens
// every version this identity wrote through its self wrap, so the home is
// kept at mode 0700 and backed up as a secret.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/payee"
)

// Version is the state file's format version.
const Version = 1

// File is the state file's name in the home.
const File = "state.json"

// The kinds of object a home publishes.
const (
	KindSecret = "secret"
	KindToken  = "vault-token"
	KindSweep  = "sweep"
)

// The kinds of funding tree, each under its own key and basket (spec
// section 12.4).
const (
	TreeSecret = "secret"
	TreeChain  = "chain"
)

// TreeKinds are the tree kinds in a fixed order.
var TreeKinds = []string{TreeSecret, TreeChain}

// State is one identity's state.
type State struct {
	Version int `json:"version"`
	// Identity is the identity key, compressed hex.
	Identity string `json:"identity"`
	// Crypts are the crypts this home created (crypt new).
	Crypts []string `json:"crypts,omitempty"`

	// Trees are the funding trees by kind.
	Trees map[string]*TreeSet `json:"trees,omitempty"`

	// PendingTrees are the funding trees signed for a pool coin that the
	// home has not adopted yet, each with its kind and the coin it spends:
	// the record made before a tree reaches the settlement leg, so a run
	// that stops before the tree is adopted leaves what the next command
	// needs to ask the node what became of it. Adopting a tree drops its
	// record in the same save.
	PendingTrees []PendingTree `json:"pendingTrees,omitempty"`

	// Vaults are the vaults this identity owns.
	Vaults []Vault `json:"vaults,omitempty"`

	// Outbox holds every object persisted and not yet confirmed published,
	// oldest first. A command that finds one publishes the same bytes
	// before it builds anything new.
	Outbox []Pending `json:"outbox,omitempty"`
	// Sweeps are the sweeps this home built.
	Sweeps []Sweep `json:"sweeps,omitempty"`

	// Commitments are every content key commitment this home published or
	// listed, in any vault (hash byte order, hex). A version whose
	// commitment is here is never published (spec section 6.2).
	Commitments []string `json:"commitments,omitempty"`

	// Seen is the latest token of each vault this identity verified as a
	// reader: a host that answers an older one is answering an old state.
	Seen []Seen `json:"seen,omitempty"`
	// Borg is what borg's reader has seen of each governor (its
	// reader.Memory): hosts of the hall that answer a governor on a path
	// that drops a root step it held, or a group below the gseq or epoch
	// it saw, are answering an old state, in which a member since removed
	// is still a member.
	Borg *BorgMemory `json:"borg,omitempty"`

	// Receipts are the governor's signed receipts of the releases this
	// identity was given (vread.Release), oldest first.
	Receipts []Receipt `json:"receipts,omitempty"`

	// Payments are the payments this identity made for priced questions
	// that have not mined yet, each as the BEEF the host was handed: the
	// next payment may spend the change of one, and then carries it.
	Payments []Payment `json:"payments,omitempty"`

	// OpenPayments are the payments a wallet of the home's own made for a
	// priced question and holds unsent (purse.External): recorded before
	// the payment is handed to the host, and closed once the wallet sends
	// or lets it go. One still here when a command starts was left by a
	// run that stopped, and holds the wallet's coins until it is let go.
	OpenPayments []OpenPayment `json:"openPayments,omitempty"`

	// Book is what payee settle did for this identity as a host's payee:
	// the payments it settled ("settled") and those the network refused
	// for good ("unsettleable").
	payee.Book

	// Taking is the coin pool as it stood when a command that spends from
	// it last saved this state: the record made before a coin is taken. A
	// coin leaves the pool's own file the moment it is taken, before the
	// transaction that spends it is recorded here, so a run that stops in
	// between leaves a coin in neither. The next command finds it in this
	// list and in no transaction the home records, and puts it back when
	// the node shows it unspent. It is empty whenever no command is
	// running.
	Taking []bwallet.Output `json:"taking,omitempty"`

	path       string
	beforeSave func()
}

// OnSave sets what runs before every Save: a publisher records the pool
// with it. Nil clears it.
func (s *State) OnSave(f func()) { s.beforeSave = f }

// PendingTree is a funding tree signed for a pool coin and not yet
// adopted, keyed by the tree's txid.
type PendingTree struct {
	// Kind is the tree's kind.
	Kind string `json:"kind"`
	// Tree is the record the tree is adopted as, without a proof.
	Tree funding.Tree `json:"tree"`
	// Coin is the fee coin the tree spends, as the pool held it.
	Coin bwallet.Output `json:"coin"`
	// ReturnedOnce is set when a command found the tree absent from the
	// node and the coin unspent, and put the coin back: the record is kept
	// for one more command, in case the tree reaches the node after all.
	ReturnedOnce bool `json:"returned_once,omitempty"`
}

// KeepPendingTree records p, replacing a record of the same tree.
func (s *State) KeepPendingTree(p PendingTree) {
	for i := range s.PendingTrees {
		if s.PendingTrees[i].Tree.Txid == p.Tree.Txid {
			s.PendingTrees[i] = p
			return
		}
	}
	s.PendingTrees = append(s.PendingTrees, p)
}

// PendingTreeOf finds the record of the tree txid.
func (s *State) PendingTreeOf(txid string) *PendingTree {
	for i := range s.PendingTrees {
		if s.PendingTrees[i].Tree.Txid == txid {
			return &s.PendingTrees[i]
		}
	}
	return nil
}

// DropPendingTree drops the record of the tree txid, and reports whether
// there was one.
func (s *State) DropPendingTree(txid string) bool {
	n := len(s.PendingTrees)
	s.PendingTrees = slices.DeleteFunc(s.PendingTrees, func(p PendingTree) bool { return p.Tree.Txid == txid })
	return len(s.PendingTrees) != n
}

// MintedAhead finds txid among the trees minted ahead and not adopted, of
// every kind.
func (s *State) MintedAhead(txid string) *funding.Tree {
	for _, ts := range s.Trees {
		if ts == nil {
			continue
		}
		for i := range ts.Ahead {
			if ts.Ahead[i].Txid == txid {
				return &ts.Ahead[i]
			}
		}
	}
	return nil
}

// UnsettledTrees are the records of trees the home records nowhere else:
// those a command has yet to ask the node about. A tree minted ahead and
// recorded in its kind's Ahead keeps its record until it is adopted, and
// is settled.
func (s *State) UnsettledTrees() []PendingTree {
	var out []PendingTree
	for _, p := range s.PendingTrees {
		if s.MintedAhead(p.Tree.Txid) == nil {
			out = append(out, p)
		}
	}
	return out
}

// TreeSet is one kind's funding trees: the one carriers spend now, every
// tree minted, and the trees minted ahead and never adopted when a run
// ended (on the chain, in no other list, kept so a sweep finds them).
type TreeSet struct {
	Tree  *funding.Tree  `json:"tree,omitempty"`
	Trees []funding.Tree `json:"trees,omitempty"`
	Ahead []funding.Tree `json:"ahead,omitempty"`
}

// Set is the tree set of kind, made when absent.
func (s *State) Set(kind string) *TreeSet {
	if s.Trees == nil {
		s.Trees = map[string]*TreeSet{}
	}
	ts := s.Trees[kind]
	if ts == nil {
		ts = &TreeSet{}
		s.Trees[kind] = ts
	}
	return ts
}

// TreeOf finds a funding tree of any kind the home recorded, and its kind.
func (s *State) TreeOf(txid string) (*funding.Tree, string, bool) {
	for _, kind := range TreeKinds {
		ts := s.Trees[kind]
		if ts == nil {
			continue
		}
		if ts.Tree != nil && ts.Tree.Txid == txid {
			return ts.Tree, kind, true
		}
		for i := range ts.Trees {
			if ts.Trees[i].Txid == txid {
				return &ts.Trees[i], kind, true
			}
		}
		for i := range ts.Ahead {
			if ts.Ahead[i].Txid == txid {
				return &ts.Ahead[i], kind, true
			}
		}
	}
	return nil, "", false
}

// Vault is one vault this identity owns.
type Vault struct {
	// ID is the vault identifier, 64 lowercase hex digits.
	ID    string `json:"id"`
	Crypt string `json:"crypt"`
	Name  string `json:"name"`
	// Hall, Origin and Group name the borg group whose epochs key the
	// vault: group Group of the governor [Hall, Origin] (origin hex).
	Hall   string   `json:"hall"`
	Origin string   `json:"origin"`
	Group  string   `json:"group"`
	Anchor uint64   `json:"anchor"`
	Labels []string `json:"labels"`
	// Tokens are its chain, mined, in seq order.
	Tokens []Token `json:"tokens,omitempty"`
	// Pending is a transition built and persisted, not yet known mined.
	Pending *Transition `json:"pending,omitempty"`
	// Versions are every version of every secret this home published in
	// the vault, oldest first.
	Versions []SecretVersion `json:"versions,omitempty"`
}

// Token is one mined vault token.
type Token struct {
	Seq    uint64 `json:"seq"`
	Txid   string `json:"txid"`
	RawHex string `json:"rawHex"`
	// BumpHex is its proof and Height its block's height.
	BumpHex string `json:"bumpHex"`
	Height  uint32 `json:"height"`
	// Record is the token's vault record, hex; Vout its token output.
	Record string `json:"record"`
	Vout   uint32 `json:"vout"`
	// Parent is the transaction its predecessor input spends: the token at
	// seq - 1, or at seq 0 the chain tree.
	Parent string `json:"parent"`
	// Published is set once every host named took it.
	Published bool `json:"published,omitempty"`
}

// SecretVersion is one version of one secret, as its owner keeps it.
type SecretVersion struct {
	// Name is the secret's name; ID its identifier, hex.
	Name    string `json:"name"`
	ID      string `json:"id"`
	Version uint64 `json:"version"`
	// ContentID and Commitment are the version's, hash byte order, hex.
	ContentID  string `json:"contentId"`
	Commitment string `json:"commitment"`
	Epoch      uint64 `json:"epoch"`
	Label      string `json:"label"`
	// Txid is the carrier's txid, display order.
	Txid string `json:"txid"`
	// Tree and Vout are the secret-tree output the carrier spends: a sweep
	// of it retracts the version.
	Tree string `json:"tree"`
	Vout uint32 `json:"vout"`
	// Raw is the carrier's transaction, hex: its one output holds the
	// record, with the ciphertext when it is carried. Emptied once the
	// version is swept. The funding tree it spends is kept with the trees,
	// and the BEEF it is published in stays in the outbox only until every
	// host named took it.
	Raw string `json:"raw,omitempty"`
	// Hash is the ciphertext's SHA-256, hex; Stored is set when the
	// ciphertext is not carried and was written to the content directory.
	Hash   string `json:"hash"`
	Stored bool   `json:"stored,omitempty"`
	// Listed is set once a mined token of the vault lists the version, with
	// that token's seq.
	Listed bool   `json:"listed,omitempty"`
	Seq    uint64 `json:"seq,omitempty"`
	// Ended is set once a later token replaced or retired the version.
	Ended bool `json:"ended,omitempty"`
	// Swept is the sweep that spent its funding output.
	Swept string `json:"swept,omitempty"`
	// Created is the record's claim; RotateEvery and NotAfter the
	// payload's, kept so that what is due is computed without a read.
	Created     uint64 `json:"created"`
	RotateEvery uint64 `json:"rotateEvery,omitempty"`
	NotAfter    uint64 `json:"notAfter,omitempty"`
}

// Transition is a vault token built and persisted before it is sent.
type Transition struct {
	// Vault is the vault's identifier.
	Vault string `json:"vault"`
	Seq   uint64 `json:"seq"`
	Txid  string `json:"txid"`
	// RawHex is the signed transaction, Record its vault record.
	RawHex string `json:"rawHex"`
	Record string `json:"record"`
	Vout   uint32 `json:"vout"`
	// Parent is the transaction its predecessor input spends, and
	// ParentVout the output.
	Parent     string `json:"parent"`
	ParentVout uint32 `json:"parentVout"`
	// Fee is the pool coin that pays its fee, as the pool held it.
	Fee *bwallet.Output `json:"fee,omitempty"`
	// Submitted is set once the settlement leg took it.
	Submitted bool `json:"submitted,omitempty"`
	// What describes it in notes.
	What string `json:"what,omitempty"`
}

// Pending is one object persisted before it is published.
type Pending struct {
	Kind  string `json:"kind"`
	Crypt string `json:"crypt"`
	Txid  string `json:"txid"`
	// Beef is the object's BEEF, hex.
	Beef string `json:"beef"`
	// The lookup that confirms a host holds it, when the host's answer to
	// the submission admitted nothing: for a secret the owner, vault,
	// secret and version (version class); for a token the owner, vault and
	// seq (vault-seq class); for a sweep one outpoint it spends.
	Org      string `json:"org,omitempty"`
	Vault    string `json:"vault,omitempty"`
	Seq      uint64 `json:"seq,omitempty"`
	Secret   string `json:"secret,omitempty"`
	Version  uint64 `json:"version,omitempty"`
	Outpoint string `json:"outpoint,omitempty"`
	// NotBefore is the Unix time before which it is not published: a mined
	// object waits for the propagation delay (spec section 8.3).
	NotBefore int64 `json:"notBefore,omitempty"`
}

// Mined reports whether a pending object is a mined one, which every host
// named must take.
func (p Pending) Mined() bool { return p.Kind == KindToken || p.Kind == KindSweep }

// Sweep is one mined transaction spending funding-tree outputs: output 0 a
// funding-shaped tombstone, so a host admits it, and every carrier that
// spent one of Vouts retracted once it mines.
type Sweep struct {
	Tree  string   `json:"tree"`
	Vouts []uint32 `json:"vouts"`
	Crypt string   `json:"crypt"`
	// Crypts are every crypt the sweep is published in: Crypt, and every
	// other crypt that holds a version funded by an output it spends. A
	// funding tree is the identity's, not a crypt's.
	Crypts []string `json:"crypts,omitempty"`
	Txid   string   `json:"txid"`
	// Adopted is set for a spend this home did not build, or built and
	// gave up on: the node named it as the spender of an output, and the
	// home took it as the sweep it is.
	Adopted bool `json:"adopted,omitempty"`
	// RawHex is the signed sweep; BumpHex and Height are set once it mined.
	RawHex    string `json:"rawHex"`
	BumpHex   string `json:"bumpHex,omitempty"`
	Height    uint32 `json:"height,omitempty"`
	Submitted bool   `json:"submitted,omitempty"`
	// Done is set once it is mined and handed to the outbox.
	Done bool `json:"done,omitempty"`
	// Fee is the pool coin that pays its fee, as the pool held it.
	Fee *bwallet.Output `json:"fee,omitempty"`
	// Failed is why the network refused it, once it did.
	Failed string `json:"failed,omitempty"`
}

// Seen is the latest token of one vault this identity verified.
type Seen struct {
	Crypt string `json:"crypt"`
	Org   string `json:"org"`
	Vault string `json:"vault"`
	Seq   uint64 `json:"seq"`
	Txid  string `json:"txid"`
}

// BorgMemory is borg's reader's memory, by governor ([hall, origin hex]).
type BorgMemory struct {
	Held  []BorgHeld  `json:"held,omitempty"`
	Seen  []BorgSeen  `json:"seen,omitempty"`
	Final []BorgFinal `json:"final,omitempty"`
}

// BorgHeld is the walk last accepted for a governor: txids, hex.
type BorgHeld struct {
	Hall   string   `json:"hall"`
	Origin string   `json:"origin"`
	Spine  []string `json:"spine"`
	Steps  []string `json:"steps,omitempty"`
	Tip    string   `json:"tip"`
}

// BorgSeen is the highest gseq and epoch seen of one group.
type BorgSeen struct {
	Hall   string `json:"hall"`
	Origin string `json:"origin"`
	Group  string `json:"group"`
	GSeq   uint64 `json:"gseq"`
	Epoch  uint64 `json:"epoch"`
}

// BorgFinal is a recovery anchor's final answer: spent by By, or unspent
// for good.
type BorgFinal struct {
	Outpoint string `json:"outpoint"`
	By       string `json:"by,omitempty"`
	Spent    bool   `json:"spent"`
}

// Receipt is one release the governor allowed: its signed receipt (borg's
// receipt record and the signature over it, hex) and what it released.
type Receipt struct {
	Vault   string `json:"vault"`
	Secret  string `json:"secret"`
	Version uint64 `json:"version"`
	// Tip is the governor's tip the receipt was signed at, hex.
	Tip       string `json:"tip"`
	Record    string `json:"record"`
	Signature string `json:"signature"`
}

// Payment is a payment this identity made that has not mined yet.
type Payment struct {
	Txid string `json:"txid"`
	// Beef is the payment as Atomic BEEF, hex, with its ancestry back to
	// each proof.
	Beef string `json:"beef"`
}

// OpenPayment is a payment a wallet of the home's own holds unsent: the
// wallet's reference for the action, hex, and its txid.
type OpenPayment struct {
	Reference string `json:"reference"`
	Txid      string `json:"txid,omitempty"`
	// Accepted is set once the host answered for the payment (the answer,
	// or a hold for confirmation): the host has it and may broadcast it at
	// any time, now or when its payee settles, so it is only ever sent,
	// never let go.
	Accepted bool `json:"accepted,omitempty"`
}

// AcceptOpenPayment marks the open payment txid names as accepted by the
// host. It reports whether the state changed.
func (s *State) AcceptOpenPayment(txid string) bool {
	for i := range s.OpenPayments {
		if s.OpenPayments[i].Txid == txid && !s.OpenPayments[i].Accepted {
			s.OpenPayments[i].Accepted = true
			return true
		}
	}
	return false
}

// OpenPayment records a payment the wallet holds unsent (open), or closes
// its record (not open). It reports whether the state changed.
func (s *State) OpenPayment(reference, txid string, open bool) bool {
	i := slices.IndexFunc(s.OpenPayments, func(o OpenPayment) bool { return o.Reference == reference })
	switch {
	case open && i < 0:
		s.OpenPayments = append(s.OpenPayments, OpenPayment{Reference: reference, Txid: txid})
	case !open && i >= 0:
		s.OpenPayments = slices.Delete(s.OpenPayments, i, i+1)
	default:
		return false
	}
	return true
}

// PaymentOf finds an unmined payment of this identity's.
func (s *State) PaymentOf(txid string) *Payment {
	for i := range s.Payments {
		if s.Payments[i].Txid == txid {
			return &s.Payments[i]
		}
	}
	return nil
}

// KeepPayments drops every payment whose txid is not in waiting: it mined,
// and its change needs no ancestry any more. It reports whether any went.
func (s *State) KeepPayments(waiting []string) bool {
	n := len(s.Payments)
	s.Payments = slices.DeleteFunc(s.Payments, func(p Payment) bool { return !slices.Contains(waiting, p.Txid) })
	return len(s.Payments) != n
}

// Load reads the home's state, or a new one for identity when the home has
// none yet.
func Load(home, identity string) (*State, error) {
	p := filepath.Join(home, File)
	raw, err := os.ReadFile(p) //nolint:gosec // the home's own file
	if errors.Is(err, os.ErrNotExist) {
		return &State{Version: Version, Identity: identity, path: p}, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("state %s: %w", p, err)
	}
	if s.Version != Version {
		return nil, fmt.Errorf("state %s: version %d, this bsecret reads %d", p, s.Version, Version)
	}
	if identity != "" && s.Identity != identity {
		return nil, fmt.Errorf("state %s: belongs to identity %s, not this home's %s", p, s.Identity, identity)
	}
	s.path = p
	return &s, nil
}

// Save writes the state atomically at mode 0600.
func (s *State) Save() error {
	if s.beforeSave != nil {
		s.beforeSave()
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomic(s.path, append(raw, '\n'), 0o600)
}

// AddCrypt records a crypt this home created, once.
func (s *State) AddCrypt(crypt string) {
	if !slices.Contains(s.Crypts, crypt) {
		s.Crypts = append(s.Crypts, crypt)
	}
}

// Done removes a published object from the outbox.
func (s *State) Done(txid, crypt string) {
	s.Outbox = slices.DeleteFunc(s.Outbox, func(p Pending) bool { return p.Txid == txid && p.Crypt == crypt })
}

// Queued reports whether txid is in the outbox for crypt. A sweep is
// published in every crypt it retracts a version of, so an object is one
// transaction in one crypt.
func (s *State) Queued(txid, crypt string) bool {
	return slices.ContainsFunc(s.Outbox, func(p Pending) bool { return p.Txid == txid && p.Crypt == crypt })
}

// InFlight is the sweep built and not yet finished, if there is one.
func (s *State) InFlight() *Sweep {
	for i := range s.Sweeps {
		if !s.Sweeps[i].Done && s.Sweeps[i].Failed == "" {
			return &s.Sweeps[i]
		}
	}
	return nil
}

// VaultByID finds one of the home's vaults by identifier.
func (s *State) VaultByID(id string) *Vault {
	for i := range s.Vaults {
		if s.Vaults[i].ID == id {
			return &s.Vaults[i]
		}
	}
	return nil
}

// Committed reports whether a commitment (hash byte order, hex) was
// published or listed by this home before.
func (s *State) Committed(c string) bool { return slices.Contains(s.Commitments, c) }

// Commit records a commitment, once.
func (s *State) Commit(c string) {
	if !s.Committed(c) {
		s.Commitments = append(s.Commitments, c)
	}
}

// Latest is the chain's last token, or nil.
func Latest(ts []Token) *Token {
	if len(ts) == 0 {
		return nil
	}
	return &ts[len(ts)-1]
}

// VersionOf finds a version of a secret (by identifier, hex) the home
// published: the one with the given content id when cid is not empty, else
// the highest listed and not ended.
func (v *Vault) VersionOf(id, cid string) *SecretVersion {
	var best *SecretVersion
	for i := range v.Versions {
		x := &v.Versions[i]
		if x.ID != id {
			continue
		}
		if cid != "" {
			if x.ContentID == cid {
				return x
			}
			continue
		}
		if x.Listed && !x.Ended && (best == nil || x.Version > best.Version) {
			best = x
		}
	}
	return best
}

// ByTxid finds a version by its carrier's txid.
func (v *Vault) ByTxid(txid string) *SecretVersion {
	for i := range v.Versions {
		if v.Versions[i].Txid == txid {
			return &v.Versions[i]
		}
	}
	return nil
}

// SeenOf is the latest token of a vault this identity verified, or nil.
func (s *State) SeenOf(crypt, org, vault string) *Seen {
	for i := range s.Seen {
		x := &s.Seen[i]
		if x.Crypt == crypt && x.Org == org && x.Vault == vault {
			return x
		}
	}
	return nil
}

// See records a verified latest token, never moving a vault backwards.
func (s *State) See(v Seen) {
	if old := s.SeenOf(v.Crypt, v.Org, v.Vault); old != nil {
		if v.Seq >= old.Seq {
			*old = v
		}
		return
	}
	s.Seen = append(s.Seen, v)
}

// Forget drops what was seen of a vault: the token remembered is no longer
// mined, so a reorganization displaced it (spec section 14).
func (s *State) Forget(crypt, org, vault string) {
	s.Seen = slices.DeleteFunc(s.Seen, func(x Seen) bool { return x.Crypt == crypt && x.Org == org && x.Vault == vault })
}

// WriteAtomic writes data to path through a temporary file in the same
// directory, synced and renamed, then syncs the directory, so a crash
// leaves either the old file or the new one.
func WriteAtomic(path string, data []byte, perm os.FileMode) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(f.Name())
		}
	}()
	if err = f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir) //nolint:gosec // the home's own directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// chainFile is where a reader keeps the chain of one vault it verified: the
// tokens from seq 0, each as a host answered it, so that the next read
// starts from the token it remembers and asks the hosts only what came
// after (docs/spec.md section 14). The tokens are public, mined
// transactions with their proofs: the file holds no secret.
func chainFile(home, crypt, org, vault string) string {
	return filepath.Join(home, "chains", crypt+"-"+org+"-"+vault+".json")
}

// LoadChain reads the tokens a reader kept of a vault, in seq order from 0;
// nil when it kept none.
func LoadChain(home, crypt, org, vault string) [][]byte {
	raw, err := os.ReadFile(chainFile(home, crypt, org, vault)) //nolint:gosec // the home's own file
	if err != nil {
		return nil
	}
	var out [][]byte
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return out
}

// SaveChain keeps the tokens of a vault a reader verified, atomically.
func SaveChain(home, crypt, org, vault string, beefs [][]byte) error {
	p := chainFile(home, crypt, org, vault)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(beefs)
	if err != nil {
		return err
	}
	return WriteAtomic(p, raw, 0o600)
}

// DropChain forgets the tokens kept of a vault.
func DropChain(home, crypt, org, vault string) {
	_ = os.Remove(chainFile(home, crypt, org, vault))
}
