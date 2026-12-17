package main

import (
	"context"
	"encoding/hex"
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
	// failStatus makes the next sendWith answer the status "failed" with
	// no error, and send nothing.
	failStatus bool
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
	if _, err := h.chain.Generate(10, a.AddressString); err != nil {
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
		res := &wallet.CreateActionResult{}
		for _, id := range args.Options.SendWith {
			if d.failStatus {
				// As BSV Desktop answers a send it cannot make: no error.
				d.failStatus = false
				res.SendWithResults = append(res.SendWithResults, wallet.SendWithResult{Txid: id, Status: wallet.ActionResultStatusFailed})
				continue
			}
			res.SendWithResults = append(res.SendWithResults, wallet.SendWithResult{Txid: id, Status: wallet.ActionResultStatusUnproven})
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
		return res, nil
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
// home's state. A later priced question sends it when the host accepted
// it or the chain knows it, and lets go only one no host accepted that the
// chain does not know.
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

	failNext := func() {
		desk.mu.Lock()
		desk.failSend = true
		desk.mu.Unlock()
	}
	check := func(what string, r result, open, sent, aborted int, has string) {
		t.Helper()
		gs, gh, ga := desk.counts()
		if st := h.state("desk"); len(st.OpenPayments) != open || gs != sent || ga != aborted || gh != open || !strings.Contains(r.stderr, has) {
			t.Fatalf("%s: %d open, sent %d held %d aborted %d; want %d open, sent %d, aborted %d, with %q\n%s",
				what, len(st.OpenPayments), gs, gh, ga, open, sent, aborted, has, r.stderr)
		}
	}

	// The host answers and the wallet does not send the payment: it stays
	// open in the home, recorded as accepted by the host.
	failNext()
	r = h.must("desk", own("history", "db/password")...)
	check("a payment the wallet did not send", r, 1, 1, 0, "not broadcast from here")
	if st := h.state("desk"); !st.OpenPayments[0].Accepted {
		t.Fatal("the open payment is not recorded as accepted")
	}
	// The chain does not know it (this host broadcasts nothing; its payee
	// would, later), and it is never let go: the next priced question has
	// the wallet send it. A send that fails keeps it open.
	failNext()
	r = h.must("desk", own("history", "db/password")...)
	check("a resend that failed", r, 1, 2, 0, "kept open and sent again")
	// So does one the wallet answers "failed" for with no error, as BSV
	// Desktop does: it is not taken for sent.
	desk.mu.Lock()
	desk.failStatus = true
	desk.mu.Unlock()
	r = h.must("desk", own("history", "db/password")...)
	check("a resend answered failed", r, 1, 3, 0, "answers that it cannot send it")
	r = h.must("desk", own("history", "db/password")...)
	check("an accepted payment sent again", r, 0, 5, 0, "the host accepted it, and the wallet sent it")

	// A payment no host accepted (a run stopped before any answer) that
	// the chain does not know is let go: its coins are the wallet's again.
	ref, txid := desk.leftOpen(t, false)
	h.addOpen("desk", ref, txid)
	r = h.must("desk", own("history", "db/password")...)
	check("a payment never accepted", r, 0, 6, 1, "never accepted by a host and unknown to the chain, is let go")

	// One no host accepted that the chain knows all the same was
	// broadcast: it is sent, not let go.
	ref, txid = desk.leftOpen(t, true)
	h.addOpen("desk", ref, txid)
	r = h.must("desk", own("history", "db/password")...)
	check("a payment the chain knows", r, 0, 8, 1, "it is on chain")
}

// leftOpen makes a payment the wallet holds unsent, as a run that stopped
// would leave one, broadcast or not, and returns its reference and txid.
func (d *deskWallet) leftOpen(t *testing.T, broadcast bool) ([]byte, string) {
	t.Helper()
	ctx := context.Background()
	a, _ := script.NewAddressFromPublicKey(d.key.PubKey(), true)
	lock, _ := p2pkh.Lock(a)
	no := false
	res, err := d.CreateAction(ctx, wallet.CreateActionArgs{Outputs: []wallet.CreateActionOutput{{Satoshis: 5, LockingScript: *lock}},
		Options: &wallet.CreateActionOptions{SignAndProcess: &no}}, "")
	if err != nil {
		t.Fatal(err)
	}
	ref := res.SignableTransaction.Reference
	signed, err := d.SignAction(ctx, wallet.SignActionArgs{Reference: ref}, "")
	if err != nil {
		t.Fatal(err)
	}
	if broadcast {
		d.mu.Lock()
		tx := d.held[string(ref)]
		d.mu.Unlock()
		if err := d.chain.Send(tx); err != nil {
			t.Fatal(err)
		}
	}
	return ref, signed.Txid.String()
}

// addOpen records in a home's state the open payment the wallet holds
// under ref, as CreateAction's record would have.
func (h *harness) addOpen(name string, ref []byte, txid string) {
	h.t.Helper()
	path := filepath.Join(h.dir, name, state.File)
	raw, err := os.ReadFile(path)
	if err != nil {
		h.t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		h.t.Fatal(err)
	}
	doc["openPayments"] = []any{map[string]any{"reference": hex.EncodeToString(ref), "txid": txid}}
	if raw, err = json.MarshalIndent(doc, "", "  "); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		h.t.Fatal(err)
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
