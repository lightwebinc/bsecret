// Package testmint makes fresh bsecret objects the golden vectors do not
// hold, for the Go module's scenario tests: funding trees and vault tokens
// mined on a local chain, secrets sealed and wrapped, carriers and sweeps.
// Owner and Vault are a minimal stand-in for an organization's tooling:
// they keep each vault's set and build every transition the way spec
// section 7.1 says, or, on request, the way it says not to. Every key is
// drawn from a fixed label, so a party is the same on every run. It is the
// Go twin of the TypeScript module's test rig (host/src/testmint.ts), and
// nothing here is part of the module a host loads.
package testmint

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/pushdrop"

	"github.com/lightwebinc/bsecret/internal/secrec"
	"github.com/lightwebinc/bsecret/internal/vectors"
)

// GovernorOrigin is the governor origin every test vault names: a test
// outpoint, never a real one.
var GovernorOrigin = func() (o [secrec.OriginLen]byte) {
	copy(o[:], bytes.Repeat([]byte{0xb5}, 32))
	return
}()

// t0 is the claimed creation time of every record, in Unix seconds.
const t0 = 1798761600

// Sha is SHA-256 of a label.
func Sha(s string) [32]byte { return sha256.Sum256([]byte(s)) }

// Chain is a local chain: blocks of two, each a minted transaction beside a
// fixed sibling. Headers is its header source, a chain tracker the module
// mounts over; Orphan and Restore change it in place.
type Chain struct {
	Headers vectors.Headers
	height  uint32
}

// NewChain is a chain whose first block is at height first.
func NewChain(first uint32) *Chain { return &Chain{Headers: vectors.Headers{}, height: first} }

// Mine gives tx a proof in a new block and returns it.
func (c *Chain) Mine(tx *transaction.Transaction) *transaction.Transaction {
	h := c.height
	c.height++
	t := true
	sib := chainhash.Hash(bytes.Repeat([]byte{0x55}, 32))
	tx.MerklePath = transaction.NewMerklePath(h, [][]*transaction.PathElement{{
		{Offset: 0, Hash: &sib},
		{Offset: 1, Hash: tx.TxID(), Txid: &t},
	}})
	root, err := tx.MerklePath.ComputeRoot(tx.TxID())
	if err != nil {
		panic(err)
	}
	c.Headers[h] = *root
	return tx
}

// Orphan takes the block at height out of the best chain, as a
// reorganization does, and returns its root for Restore.
func (c *Chain) Orphan(height uint32) chainhash.Hash {
	r := c.Headers[height]
	delete(c.Headers, height)
	return r
}

// Restore puts a block back into the best chain.
func (c *Chain) Restore(height uint32, root chainhash.Hash) { c.Headers[height] = root }

// Party is one identity: its key, its wallet and its compressed public key.
type Party struct {
	Key *ec.PrivateKey
	W   wallet.Interface
	Hex string
}

// NewParty is the party drawn from label.
func NewParty(label string) *Party {
	k := Sha("bsecret/test/party/" + label)
	priv, _ := ec.PrivateKeyFromBytes(k[:])
	w, err := wallet.NewCompletedProtoWallet(priv)
	if err != nil {
		panic(err)
	}
	return &Party{Key: priv, W: w, Hex: hex.EncodeToString(priv.PubKey().Compressed())}
}

// ID is the party's compressed identity key.
func (p *Party) ID() []byte { return p.Key.PubKey().Compressed() }

func (p *Party) lockingKey(d pushdrop.Derivation) *ec.PublicKey {
	k, err := d.ExpectedLockingKey(p.Key.PubKey())
	if err != nil {
		panic(err)
	}
	return k
}

func (p *Party) unlocker(d pushdrop.Derivation) transaction.UnlockingScriptTemplate {
	return d.Unlocker(context.Background(), p.W, "")
}

func params(d pushdrop.Derivation) carrier.Params {
	return carrier.Params{Derivation: d, FundingTag: secrec.TagFunding,
		ValidatePayload: func([]byte) error { return nil }, ErrIdentity: secrec.ErrIdentity}
}

var nowhere int

// fromNowhere is a transaction with one unsigned input of an outpoint no
// one holds.
func fromNowhere(outs ...*transaction.TransactionOutput) *transaction.Transaction {
	nowhere++
	src := chainhash.Hash(Sha(fmt.Sprintf("bsecret/test/nowhere/%d", nowhere)))
	tx := transaction.NewTransaction()
	tx.AddInput(&transaction.TransactionInput{SourceTXID: &src, UnlockingScript: &script.Script{}, SequenceNumber: transaction.MaxTxInSequenceNum})
	for _, o := range outs {
		tx.AddOutput(o)
	}
	return tx
}

// fundingTree is a mined tree of n outputs of 1000 satoshis, locked to
// owner's funding script under d.
func fundingTree(owner *Party, d pushdrop.Derivation, n int, c *Chain) *transaction.Transaction {
	s := script.Script(secrec.FundingScript(owner.lockingKey(d)))
	outs := make([]*transaction.TransactionOutput, n)
	for i := range outs {
		outs[i] = &transaction.TransactionOutput{Satoshis: 1000, LockingScript: &s}
	}
	return c.Mine(fromNowhere(outs...))
}

// Carrier is a carrier of record spending output vout of owner's tree.
func Carrier(tree *transaction.Transaction, vout uint32, owner *Party, record []byte) (*transaction.Transaction, error) {
	return carrier.Mint(context.Background(), owner.W, "", params(secrec.SecretDerivation), record, tree, vout)
}

// Sweep is a mined sweep of outputs vouts of owner's secret tree: its
// tombstone, funding-shaped, at output 0.
func Sweep(tree *transaction.Transaction, vouts []uint32, owner *Party, c *Chain) (*transaction.Transaction, error) {
	tx := transaction.NewTransaction()
	var value uint64
	for _, v := range vouts {
		if err := tx.AddInputFrom(tree.TxID().String(), v, tree.Outputs[v].LockingScript.String(), tree.Outputs[v].Satoshis, owner.unlocker(secrec.SecretDerivation)); err != nil {
			return nil, err
		}
		tx.Inputs[len(tx.Inputs)-1].SourceTransaction = tree
		value += tree.Outputs[v].Satoshis
	}
	s := script.Script(secrec.FundingScript(owner.lockingKey(secrec.SecretDerivation)))
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: value, LockingScript: &s})
	if err := tx.Sign(); err != nil {
		return nil, err
	}
	return c.Mine(tx), nil
}

// Epoch is one epoch of a vault's group, as the organization that sampled
// its key holds it: a stand-in, its id and key drawn from a label.
type Epoch struct {
	Epoch     uint64
	ID        [32]byte
	Symmetric [32]byte
}

// EpochOf is the stand-in epoch of label.
func EpochOf(label string, epoch uint64) Epoch {
	k := Sha(fmt.Sprintf("bsecret/test/epoch/%s/%d", label, epoch))
	if err := secrec.CheckScalar(k); err != nil {
		panic(err)
	}
	return Epoch{Epoch: epoch, ID: Sha(fmt.Sprintf("bsecret/test/epoch-id/%s/%d", label, epoch)), Symmetric: secrec.SymmetricKey(k)}
}

// Owner is a minimal organization's tooling over a local chain: its party,
// its two funding trees and the outputs of each it has handed out.
type Owner struct {
	Crypt      string
	Party      *Party
	SecretTree *transaction.Transaction
	ChainTree  *transaction.Transaction
	Chain      *Chain
	secretAt   uint32
	chainAt    uint32
	drawn      int
}

// NewOwner is the owner drawn from label, with secret and chain trees of
// trees and chains outputs.
func NewOwner(crypt, label string, c *Chain, trees, chains int) *Owner {
	p := NewParty(label)
	return &Owner{Crypt: crypt, Party: p, Chain: c,
		SecretTree: fundingTree(p, secrec.SecretDerivation, trees, c),
		ChainTree:  fundingTree(p, secrec.ChainDerivation, chains, c)}
}

// Hex is the owner's identity key in hex.
func (o *Owner) Hex() string { return o.Party.Hex }

// NextSecretVout hands out the next secret-tree output.
func (o *Owner) NextSecretVout() uint32 { v := o.secretAt; o.secretAt++; return v }

// draw is a fresh content key and salt: stand-ins for random draws, never
// the same twice.
func (o *Owner) draw() (k [32]byte, salt [secrec.SaltLen]byte, iv [32]byte) {
	for {
		n := o.drawn
		o.drawn++
		k = Sha(fmt.Sprintf("bsecret/test/key/%s/%d", o.Party.Hex, n))
		if secrec.CheckScalar(k) != nil {
			continue
		}
		s := Sha(fmt.Sprintf("bsecret/test/salt/%s/%d", o.Party.Hex, n))
		copy(salt[:], s[:])
		return k, salt, Sha(fmt.Sprintf("bsecret/test/iv/%s/%d", o.Party.Hex, n))
	}
}

// Vault is a new vault keyed to group at epoch, its identifier that of the
// next chain-tree output. Its first token is not yet minted.
func (o *Owner) Vault(name, hall string, group [secrec.GroupIDLen]byte, e Epoch) *Vault {
	vout := o.chainAt
	o.chainAt++
	return &Vault{Owner: o, Name: name, Hall: hall, Group: group, Epoch: e, Labels: secrec.DefaultLabels,
		ID: secrec.VaultID([32]byte(*o.ChainTree.TxID()), vout), chainVout: vout,
		set: map[[32]byte]member{}, Last: map[string]*Version{}}
}

// Version is one version of one secret as the owner made it, and its
// carrier.
type Version struct {
	Name   string
	Secret *secrec.Secret
	Record []byte
	CID    [32]byte
	Tx     *transaction.Transaction
	// Vout is the secret-tree output its carrier spends.
	Vout uint32
}

// Txid is the carrier's txid in display order.
func (v *Version) Txid() string { return v.Tx.TxID().String() }

// Minted is a mined token and the BEEF it is published in.
type Minted struct {
	Tx     *transaction.Transaction
	BEEF   []byte
	Rec    *secrec.Vault
	Parent *transaction.Transaction
}

// Txid is the token's txid in display order.
func (m *Minted) Txid() string { return m.Tx.TxID().String() }

type member struct {
	v     *Version
	epoch uint64
}

// Vault is one vault of an Owner: its chain, its set and the last version
// it made of each name.
type Vault struct {
	Owner  *Owner
	Name   string
	Hall   string
	Group  [secrec.GroupIDLen]byte
	Epoch  Epoch
	Labels []string
	ID     [32]byte
	Tip    *Minted
	// History is every token minted, in seq order.
	History   []*Minted
	Last      map[string]*Version
	chainVout uint32
	set       map[[32]byte]member
}

// IDHex is the vault's identifier in hex.
func (v *Vault) IDHex() string { return hex.EncodeToString(v.ID[:]) }

// SecretHex is the identifier of the secret name, in hex.
func (v *Vault) SecretHex(name string) string {
	id, err := secrec.SecretID(v.ID, name)
	if err != nil {
		panic(err)
	}
	return hex.EncodeToString(id[:])
}

// Fork is the same vault at the same tip, to build a competing transition
// on.
func (v *Vault) Fork() *Vault {
	f := *v
	f.History = append([]*Minted(nil), v.History...)
	f.set = map[[32]byte]member{}
	for k, x := range v.set {
		f.set[k] = x
	}
	f.Last = map[string]*Version{}
	for k, x := range v.Last {
		f.Last[k] = x
	}
	return &f
}

// VersionOpts changes how Version makes a version.
type VersionOpts struct {
	// Label is the version's label; "internal" when empty.
	Label string
	// Vout, when set, is the secret-tree output its carrier spends in place
	// of the next one.
	Vout *uint32
}

// Version is the next version of name: sealed under a fresh content key,
// wrapped to the owner and under the vault's epoch, and carried on the next
// secret-tree output.
func (v *Vault) Version(name, value string, o VersionOpts) (*Version, error) {
	o2 := v.Owner
	k, salt, iv := o2.draw()
	plain, err := (&secrec.Payload{Name: name, Value: []byte(value)}).EncodePadded(256)
	if err != nil {
		return nil, err
	}
	const segment = 16384
	cipher, err := secrec.Seal(k, salt, segment, plain)
	if err != nil {
		return nil, err
	}
	id, err := secrec.SecretID(v.ID, name)
	if err != nil {
		return nil, err
	}
	label := o.Label
	if label == "" {
		label = "internal"
	}
	s := &secrec.Secret{Crypt: o2.Crypt, Org: o2.Party.ID(), Vault: v.ID, ID: id, Version: 1, Label: label,
		Group: v.Group, Epoch: v.Epoch.Epoch, EpochID: v.Epoch.ID, Commitment: secrec.Commitment(k),
		Hash: sha256.Sum256(cipher), Length: uint64(len(cipher)), Salt: salt, Segment: segment, Created: t0 + 60, Inline: cipher}
	if before := v.Last[name]; before != nil {
		s.Version, s.Previous = before.Secret.Version+1, before.CID
	}
	cid, err := s.ContentID()
	if err != nil {
		return nil, err
	}
	if s.Self, err = secrec.WrapToSelfWithIV(o2.Party.Key, cid, k, iv); err != nil {
		return nil, err
	}
	if s.Wrap, err = secrec.WrapToEpochWithIV(v.Epoch.Symmetric, cid, k, Sha("wrap/"+hex.EncodeToString(iv[:]))); err != nil {
		return nil, err
	}
	raw, err := s.Encode()
	if err != nil {
		return nil, err
	}
	vout := o2.secretAt
	if o.Vout != nil {
		vout = *o.Vout
	} else {
		o2.secretAt++
	}
	tx, err := Carrier(o2.SecretTree, vout, o2.Party, raw)
	if err != nil {
		return nil, err
	}
	x := &Version{Name: name, Secret: s, Record: raw, CID: cid, Tx: tx, Vout: vout}
	v.Last[name] = x
	return x, nil
}

// Change is one transition: versions created and updated, names retired;
// Mutate may change the record before it is encoded.
type Change struct {
	Create []*Version
	Update []*Version
	Retire []string
	Mutate func(*secrec.Vault)
}

func entryOf(x *Version) secrec.Entry {
	return secrec.Entry{ID: x.Secret.ID, Version: x.Secret.Version, ContentID: x.CID, Commitment: x.Secret.Commitment}
}

func byID(a []secrec.Entry) []secrec.Entry {
	sort.Slice(a, func(i, j int) bool { return bytes.Compare(a[i].ID[:], a[j].ID[:]) < 0 })
	return a
}

// Token is the next transition, mined: the count, the stale count and the
// root are those the tooling's own fold gives.
func (v *Vault) Token(c Change) (*Minted, error) {
	set := map[[32]byte]member{}
	for k, x := range v.set {
		set[k] = x
	}
	rec := &secrec.Vault{Crypt: v.Owner.Crypt, Org: v.Owner.Party.ID(), Vault: v.ID, Name: v.Name, Hall: v.Hall,
		Origin: GovernorOrigin, Group: v.Group, Epoch: v.Epoch.Epoch, EpochID: v.Epoch.ID, Labels: v.Labels,
		Anchor: secrec.AnchorVersion, Create: []secrec.Entry{}, Update: []secrec.Entry{}, Retire: [][32]byte{}}
	if v.Tip != nil {
		rec.Seq, rec.Prev = v.Tip.Rec.Seq+1, [32]byte(*v.Tip.Tx.TxID())
	}
	for _, name := range c.Retire {
		id, err := secrec.SecretID(v.ID, name)
		if err != nil {
			return nil, err
		}
		delete(set, id)
		rec.Retire = append(rec.Retire, id)
	}
	sort.Slice(rec.Retire, func(i, j int) bool { return bytes.Compare(rec.Retire[i][:], rec.Retire[j][:]) < 0 })
	for _, x := range c.Update {
		rec.Update = append(rec.Update, entryOf(x))
		set[x.Secret.ID] = member{x, v.Epoch.Epoch}
	}
	for _, x := range c.Create {
		rec.Create = append(rec.Create, entryOf(x))
		set[x.Secret.ID] = member{x, v.Epoch.Epoch}
	}
	byID(rec.Create)
	byID(rec.Update)
	cur := make([]secrec.Current, 0, len(set))
	for _, x := range set {
		cur = append(cur, secrec.Current{ID: x.v.Secret.ID, Version: x.v.Secret.Version, ContentID: x.v.CID, Epoch: x.epoch, Seq: rec.Seq})
		if x.epoch < v.Epoch.Epoch {
			rec.Stale++
		}
	}
	rec.Count, rec.Root, rec.Created = uint64(len(set)), secrec.SetRoot(cur), t0+rec.Seq*600
	if c.Mutate != nil {
		c.Mutate(rec)
	}
	raw, err := rec.Encode()
	if err != nil {
		return nil, err
	}
	o := v.Owner
	parent, vout, d := o.ChainTree, v.chainVout, secrec.ChainDerivation
	if v.Tip != nil {
		parent, vout, d = v.Tip.Tx, 0, secrec.VaultDerivation
	}
	lock, err := secrec.VaultDerivation.Lock(context.Background(), o.Party.W, "", [][]byte{secrec.TagVault, raw}, true)
	if err != nil {
		return nil, err
	}
	tx := transaction.NewTransaction()
	if err := tx.AddInputFrom(parent.TxID().String(), vout, parent.Outputs[vout].LockingScript.String(), parent.Outputs[vout].Satoshis, o.Party.unlocker(d)); err != nil {
		return nil, err
	}
	tx.Inputs[0].SourceTransaction = parent
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: lock})
	if total := parent.Outputs[vout].Satoshis; total > 1 {
		addr, err := script.NewAddressFromPublicKey(o.Party.Key.PubKey(), false)
		if err != nil {
			return nil, err
		}
		change, err := p2pkh.Lock(addr)
		if err != nil {
			return nil, err
		}
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: total - 1, LockingScript: change})
	}
	if err := tx.Sign(); err != nil {
		return nil, err
	}
	o.Chain.Mine(tx)
	beef, err := secrec.TokenBEEF(tx, parent)
	if err != nil {
		return nil, err
	}
	back, err := secrec.DecodeVault(raw)
	if err != nil {
		return nil, err
	}
	m := &Minted{Tx: tx, BEEF: beef, Rec: back, Parent: parent}
	v.Tip, v.History, v.set = m, append(v.History, m), set
	return m, nil
}
