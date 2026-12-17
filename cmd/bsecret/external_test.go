package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/testchain"
	"github.com/lightwebinc/bcommon/wirewallet"

	"github.com/lightwebinc/bsecret/internal/engine"
	"github.com/lightwebinc/bsecret/internal/state"
)

// deskWallet is a BRC-100 wallet with actions, as BSV Desktop is: keys
// and signatures are a home's embedded wallet's, and createAction pays
// from coinbase coins of a key of its own, signed in signAction, sent by
// sendWith, let go by abortAction. failSend makes the next sendWith fail.
type deskWallet struct {
	wallet.Interface
	chain *testchain.Chain
	key   *ec.PrivateKey

	mu       sync.Mutex
	coins    []string
	held     map[string]*transaction.Transaction
	sent     []string
	aborted  int
	failSend bool
}

func (h *harness) deskWallet(keyholder string) (*deskWallet, string) {
	h.t.Helper()
	e, err := bwallet.Open(filepath.Join(h.dir, keyholder), engine.Profile)
	if err != nil {
		h.t.Fatal(err)
	}
	k, err := ec.NewPrivateKey()
	if err != nil {
		h.t.Fatal(err)
	}
	a, err := script.NewAddressFromPublicKey(k.PubKey(), true)
	if err != nil {
		h.t.Fatal(err)
	}
	before := map[string]bool{}
	for _, id := range h.chain.Txids() {
		before[id] = true
	}
	if _, err := h.chain.Generate(6, a.AddressString); err != nil {
		h.t.Fatal(err)
	}
	d := &deskWallet{Interface: e, chain: h.chain, key: k, held: map[string]*transaction.Transaction{}}
	for _, id := range h.chain.Txids() {
		if !before[id] {
			d.coins = append(d.coins, id)
		}
	}
	if _, err := h.chain.Generate(testchain.Maturity, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"); err != nil {
		h.t.Fatal(err)
	}
	s := httptest.NewServer(wirewallet.Serve(d))
	h.t.Cleanup(s.Close)
	return d, "wire:" + s.URL
}

func (d *deskWallet) CreateAction(_ context.Context, args wallet.CreateActionArgs, _ string) (*wallet.CreateActionResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if args.Options != nil && len(args.Options.SendWith) > 0 {
		if d.failSend {
			d.failSend = false
			return nil, errors.New("desk: broadcast failed")
		}
		for _, id := range args.Options.SendWith {
			for ref, tx := range d.held {
				if *tx.TxID() == id {
					if err := d.chain.Send(tx); err != nil {
						return nil, err
					}
					delete(d.held, ref)
					d.sent = append(d.sent, id.String())
				}
			}
		}
		return &wallet.CreateActionResult{}, nil
	}
	if len(args.Outputs) != 1 || len(d.coins) == 0 || args.Options == nil || args.Options.SignAndProcess == nil || *args.Options.SignAndProcess {
		return nil, errors.New("desk: one output, unsigned, while coin lasts")
	}
	src := d.chain.Tx(d.coins[0])
	d.coins = d.coins[1:]
	mp, _, ok := d.chain.Proof(src.TxID().String())
	if !ok {
		return nil, errors.New("desk: no proof for its coin")
	}
	src.MerklePath = mp
	unlock, err := p2pkh.Unlock(d.key, nil)
	if err != nil {
		return nil, err
	}
	tx := transaction.NewTransaction()
	tx.AddInputFromTx(src, 0, unlock)
	o := args.Outputs[0]
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: o.Satoshis, LockingScript: script.NewFromBytes(o.LockingScript)})
	a, _ := script.NewAddressFromPublicKey(d.key.PubKey(), true)
	back, _ := p2pkh.Lock(a)
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: src.Outputs[0].Satoshis - o.Satoshis - 200, LockingScript: back})
	ref := fmt.Sprintf("ref-%d", len(d.sent)+len(d.held)+d.aborted)
	d.held[ref] = tx
	return &wallet.CreateActionResult{SignableTransaction: &wallet.SignableTransaction{Reference: []byte(ref)}}, nil
}

func (d *deskWallet) SignAction(_ context.Context, args wallet.SignActionArgs, _ string) (*wallet.SignActionResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	tx := d.held[string(args.Reference)]
	if tx == nil {
		return nil, errors.New("desk: no such action")
	}
	if err := tx.Sign(); err != nil {
		return nil, err
	}
	beef, err := tx.AtomicBEEF(false)
	if err != nil {
		return nil, err
	}
	h, _ := chainhash.NewHashFromHex(tx.TxID().String())
	return &wallet.SignActionResult{Txid: *h, Tx: beef}, nil
}

func (d *deskWallet) AbortAction(_ context.Context, args wallet.AbortActionArgs, _ string) (*wallet.AbortActionResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.held[string(args.Reference)] == nil {
		return nil, errors.New("desk: action not found")
	}
	delete(d.held, string(args.Reference))
	d.aborted++
	return &wallet.AbortActionResult{Aborted: true}, nil
}

func (d *deskWallet) counts() (sent, held, aborted int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.sent), len(d.held), d.aborted
}

// A home whose key is in a wallet of its own asks a priced question and
// the wallet pays it: the payment is made unsent, handed to the host, then
// sent by the wallet. One the wallet failed to send stays open in the
// home's state; the next priced question sends it again when the chain
// knows it (the host broadcast it), and lets it go only when it does not.
func TestPricedQuestionPaidByTheHomesOwnWallet(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.vault()
	h.put("db/password", "one")
	h.identity("payee", false)
	h.identity("keyholder", false)
	desk, w := h.deskWallet("keyholder")
	own := func(args ...string) []string { return append([]string{"-wallet", w}, args...) }
	h.must("desk", own("init")...)
	h.startPaid("payee", map[string]uint64{"history": 5})

	r := h.must("desk", own("history", "db/password")...)
	if sent, held, _ := desk.counts(); !strings.Contains(r.stdout, "paid 5 sat to ") || !strings.Contains(r.stdout, "version 1 ") || sent != 1 || held != 0 {
		t.Fatalf("history through the wallet (sent %d, held %d):\n%s\n%s", sent, held, r.stdout, r.stderr)
	}
	if st := h.state("desk"); len(st.OpenPayments) != 0 || len(st.Payments) != 0 {
		t.Fatalf("after a sent payment: %d open, %d kept", len(st.OpenPayments), len(st.Payments))
	}
	// A price over the bound is refused before the wallet is asked.
	h.want(h.run("desk", "", own("history", "db/password", "-max-sats", "4")...), exitUsage, "-max-sats")

	// The wallet does not send it: the payment stays open in the home.
	failNext := func() {
		desk.mu.Lock()
		desk.failSend = true
		desk.mu.Unlock()
	}
	failNext()
	r = h.must("desk", own("history", "db/password")...)
	if st := h.state("desk"); len(st.OpenPayments) != 1 || !strings.Contains(r.stderr, "not broadcast from here") {
		t.Fatalf("a payment the wallet did not send: %d open\n%s", len(st.OpenPayments), r.stderr)
	}
	// The host's payee settles, which broadcasts it: the chain knows it, so
	// the next priced question sends it again through the wallet and lets
	// nothing go (its coins are spent on chain).
	h.must("payee", "payee", "settle", h.file("ledger-1.jsonl", string(h.paid.Ledger())))
	r = h.must("desk", own("history", "db/password")...)
	sent, held, aborted := desk.counts()
	if st := h.state("desk"); len(st.OpenPayments) != 0 || aborted != 0 || held != 0 || sent != 3 || !strings.Contains(r.stderr, "is on chain") {
		t.Fatalf("an open payment the host broadcast: %d open, sent %d held %d aborted %d\n%s", len(st.OpenPayments), sent, held, aborted, r.stderr)
	}

	// Not sent and not broadcast: the chain does not know it, so the next
	// priced question lets it go, and pays again.
	failNext()
	h.must("desk", own("history", "db/password")...)
	if st := h.state("desk"); len(st.OpenPayments) != 1 {
		t.Fatalf("a second payment the wallet did not send: %d open", len(st.OpenPayments))
	}
	r = h.must("desk", own("history", "db/password")...)
	sent, held, aborted = desk.counts()
	if st := h.state("desk"); len(st.OpenPayments) != 0 || aborted != 1 || held != 0 || sent != 4 || !strings.Contains(r.stderr, "unknown to the chain, is let go") {
		t.Fatalf("recovery: %d open, sent %d held %d aborted %d\n%s", len(st.OpenPayments), sent, held, aborted, r.stderr)
	}
}

// state reads a home's state file.
func (h *harness) state(name string) *state.State {
	h.t.Helper()
	raw, err := os.ReadFile(filepath.Join(h.dir, name, state.File))
	if err != nil {
		h.t.Fatal(err)
	}
	var st state.State
	if err := json.Unmarshal(raw, &st); err != nil {
		h.t.Fatal(err)
	}
	return &st
}
