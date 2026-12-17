package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	clients "github.com/bsv-blockchain/go-sdk/auth/clients/authhttp"
	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/heldpay"
	"github.com/lightwebinc/bcommon/jsonwallet"
	"github.com/lightwebinc/bcommon/lookup"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/producer"
	"github.com/lightwebinc/bcommon/purse"
	"github.com/lightwebinc/bcommon/termsafe"

	"github.com/lightwebinc/bsecret/internal/engine"
	"github.com/lightwebinc/bsecret/internal/limits"
	"github.com/lightwebinc/bsecret/internal/secrec"
	"github.com/lightwebinc/bsecret/internal/state"
	"github.com/lightwebinc/bsecret/internal/vread"
)

// purse is the home's embedded wallet with the pool's payer, the
// settlement leg and the header source: what a priced question from a home
// with an embedded wallet pays through, and what payee settle takes
// through. A home whose key is in a wallet of its own pays through that
// wallet (externalWay).
func (g *global) purse(ctx context.Context, h *home, hc chaintracker.ChainTracker, maxPay uint64) (*purse.Purse, error) {
	if h.e.Embedded == nil {
		return nil, usage("payee settle takes payments into the home's embedded wallet, and this home's key is in a wallet of its own (config key wallet): settle from a home with an embedded wallet")
	}
	chain, err := g.chainView()
	if err != nil {
		return nil, err
	}
	settler, arcade, err := g.settler()
	if err != nil {
		return nil, err
	}
	fees, err := g.fees(ctx, arcade)
	if err != nil {
		return nil, err
	}
	tip, err := hc.CurrentHeight(ctx)
	if err != nil {
		return nil, fmt.Errorf("chain tip: %w", err)
	}
	engine.CollectChange(ctx, h.e.Pool, chain)
	if h.st.KeepPayments(h.e.Pool.UnprovenTxids()) {
		if err := h.st.Save(); err != nil {
			return nil, err
		}
	}
	s := h.e.Signer()
	// The change of this home's own unmined payment is spendable by its
	// next payment, which carries that payment in its BEEF: a payer with
	// one coin is not held to one priced question per block.
	kept := &producer.Kept{Load: func(txid string) (*transaction.Transaction, error) {
		if p := h.st.PaymentOf(txid); p != nil {
			return funding.Rebuild("", "", p.Beef)
		}
		return nil, fmt.Errorf("transaction %s is not a payment this home keeps", txid)
	}}
	allow := func() []string {
		var ids []string
		for _, p := range h.st.Payments {
			// A payment and the unmined payments under it: the next one
			// would carry them all.
			if tx, err := kept.Tx(p.Txid); err == nil && len(purse.Unmined(tx))+1 < limits.MaxUnminedPayments {
				ids = append(ids, p.Txid)
			}
		}
		return ids
	}
	newPayer := func() *producer.Payer {
		return &producer.Payer{Pool: h.e.Pool, Tip: tip, Keys: map[string]*bwallet.Signer{s.IdentityHex(): s},
			Kept: kept, Allow: allow, Settler: settler, Chain: chain, Fees: fees, Poll: poll, Note: g.say}
	}
	return &purse.Purse{Embedded: h.e.Embedded, NewPayer: newPayer, Fees: fees, MaxPay: maxPay,
		Settler: settler, Chain: chain, Headers: hc, Wait: 10 * time.Minute, Poll: poll}, nil
}

// recordPayment records a payment this home made, so the next payment can
// spend its change before it mines. It is recorded before it is sent: from
// the moment it leaves this process the host holds a valid transaction
// that spends the coin, and a home that did not record it would not know
// its own coin was spent, or where its change is.
func recordPayment(h *home, tx *transaction.Transaction) error {
	beef, err := funding.BEEF(tx)
	if err != nil {
		return err
	}
	h.st.Payments = append(h.st.Payments, state.Payment{Txid: tx.TxID().String(), Beef: hex.EncodeToString(beef)})
	return h.st.Save()
}

// sendPayment hands a payment this home made to the network: it is this
// home's own transaction, and once it mines its change is an ordinary coin
// whenever the payee settles. A send that fails changes nothing: the payee
// broadcasts the same bytes.
func (g *global) sendPayment(ctx context.Context, way *payWay, tx *transaction.Transaction) {
	if err := way.send(ctx, tx); err != nil {
		g.say("payment %s: not broadcast from here (%s); the payee broadcasts it when it settles", vread.Short(tx.TxID().String()), firstLine(err.Error()))
	}
}

// payWay is how a priced question pays: the wallet the SDK pays through,
// what makes the payment it answered this home's, what hands it to the
// network, the chain view a held payment is watched on, and what is undone
// when the question is over.
type payWay struct {
	w     purse.Wallet
	keep  func(res *wallet.CreateActionResult) (*transaction.Transaction, error)
	send  func(ctx context.Context, tx *transaction.Transaction) error
	chain nodeapi.Chain
	poll  time.Duration
	done  func()
}

// payWay is the embedded purse for a home with an embedded wallet, and an
// External over the home's own wallet otherwise.
func (g *global) payWay(ctx context.Context, h *home, hc chaintracker.ChainTracker, maxSats uint64) (*payWay, error) {
	if h.e.Embedded == nil {
		return g.externalWay(ctx, h, maxSats)
	}
	p, err := g.purse(ctx, h, hc, maxSats)
	if err != nil {
		return nil, err
	}
	// The pool is recorded before a coin is taken from it, and a coin a
	// run that stopped took and never recorded goes back (engine.Journal).
	engine.Journal(h.st, h.e.Pool, engine.Reconcile(ctx, h.st, h.e.Pool, p.Chain, g.say))
	if err := h.st.Save(); err != nil {
		return nil, err
	}
	return &payWay{
		w: p,
		// The SDK sends a payment as soon as the wallet returns it: the
		// purse keeps it, and the home records it, before it is returned.
		keep: func(*wallet.CreateActionResult) (*transaction.Transaction, error) {
			tx := p.Settle()
			if tx == nil {
				return nil, errors.New("the wallet made no payment")
			}
			if err := recordPayment(h, tx); err != nil {
				return nil, fmt.Errorf("the payment %s could not be recorded in the home, and is not sent: %w", tx.TxID(), err)
			}
			return tx, nil
		},
		send: func(ctx context.Context, tx *transaction.Transaction) error {
			if p.Settler == nil {
				return nil
			}
			if err := p.Settler.Submit(ctx, tx); err != nil && !strings.Contains(strings.ToLower(err.Error()), "already") {
				return err
			}
			return nil
		},
		chain: p.Chain, poll: p.Poll,
		done: func() {
			engine.Unjournal(h.st)
			_ = h.st.Save()
		},
	}, nil
}

// hostAccepted records that the host answered for a payment a wallet of
// the home's own still holds unsent, before the wallet is asked to send
// it: from here the payment is the host's to broadcast, whatever the chain
// shows, and a later run must never let it go.
func (g *global) hostAccepted(h *home, tx *transaction.Transaction) {
	if h.st.AcceptOpenPayment(tx.TxID().String()) {
		if err := h.st.Save(); err != nil {
			g.say("payment %s: the home could not record that the host accepted it: %v", vread.Short(tx.TxID().String()), err)
		}
	}
}

// recoverOpen settles each payment a run that stopped left open in the
// wallet.
//
//   - A payment the host accepted (it answered for it), or one the chain
//     knows (in a mempool or mined), left this process: its coins are the
//     host's to spend, now or when its payee settles. The wallet is asked
//     to send it (sendWith), which is also how it learns the coins are
//     spent. The wallet's answer is read by its status for the payment
//     (purse.Send), not by the absence of an error. Its record is closed
//     once the wallet has sent it, or answers that it cannot send it
//     while the chain has it, and kept open for the next run otherwise.
//   - Only a payment the host never accepted and the chain does not know
//     is let go (abort), so its coins are the wallet's again.
//   - One never accepted that the chain cannot be asked about stays open:
//     letting it go could hand the wallet coins a broadcast spends.
func (g *global) recoverOpen(ctx context.Context, h *home, w wallet.Interface, ext *purse.External, chain nodeapi.Chain) {
	for _, o := range slices.Clone(h.st.OpenPayments) {
		ref, err := hex.DecodeString(o.Reference)
		id, herr := chainhash.NewHashFromHex(o.Txid)
		if err != nil || herr != nil || o.Txid == "" {
			g.say("payment %s, left open in the wallet by a run that stopped, has a broken record and is kept: let it go in the wallet by hand (label %q)", vread.Short(o.Txid), purse.Label)
			continue
		}
		known, asked := false, false
		var kerr error
		if chain != nil {
			known, kerr = knownOnChain(ctx, chain, o.Txid)
			asked = kerr == nil
		}
		switch {
		case o.Accepted || (asked && known):
			why := "the host accepted it"
			if asked && known {
				why = "it is on chain: the host broadcast it"
			}
			_, serr := purse.Send(ctx, w, g.cfg.Originator, *id)
			gone := false
			switch {
			case serr == nil:
			case walletForgot(serr):
				gone = true
			case errors.Is(serr, purse.ErrSendFailed) && asked && known:
				// The wallet has nothing it can send for it, and the chain has
				// the payment: there is nothing left to do.
				gone = true
			case errors.Is(serr, purse.ErrSendFailed):
				g.say("payment %s, left open by a run that stopped: %s, and the wallet answers that it cannot send it (it holds it no longer, or the network refused it). It is kept open and asked again at the next priced question; its record closes once the chain knows it. If the host never broadcasts it, let it go in the wallet (label %q) and remove it from openPayments in the home's state.json", vread.Short(o.Txid), why, purse.Label)
				continue
			default:
				g.say("payment %s, left open by a run that stopped: %s, and the wallet did not send it (%s); it is kept open and sent again at the next priced question", vread.Short(o.Txid), why, firstLine(serr.Error()))
				continue
			}
			if h.st.OpenPayment(o.Reference, "", false) {
				if err := h.st.Save(); err != nil {
					g.say("payment %s: its record could not be closed: %v", vread.Short(o.Txid), err)
				}
			}
			if gone {
				g.say("payment %s, left open by a run that stopped: %s, and the wallet holds it unsent no longer", vread.Short(o.Txid), why)
				continue
			}
			g.say("payment %s, left open by a run that stopped: %s, and the wallet sent it", vread.Short(o.Txid), why)
		case chain == nil:
			g.say("payment %s, left open in the wallet by a run that stopped, is kept open: with no chain view (config key chain) there is no telling whether a host broadcast it", vread.Short(o.Txid))
		case kerr != nil:
			g.say("payment %s, left open in the wallet by a run that stopped, is kept open: the chain view did not say whether it knows it (%s); asked again at the next priced question", vread.Short(o.Txid), firstLine(kerr.Error()))
		default:
			if err := ext.Abort(ctx, ref); err != nil {
				g.say("payment %s, left open in the wallet by a run that stopped, is not let go (%s): asked again at the next priced question", vread.Short(o.Txid), firstLine(err.Error()))
				continue
			}
			g.say("payment %s, left open in the wallet by a run that stopped, never accepted by a host and unknown to the chain, is let go: the coins it held are the wallet's again", vread.Short(o.Txid))
		}
	}
}

// walletForgot reports a wallet's error that it holds no unsent action
// for a payment: it sent it already, or took it from the chain. Nothing is
// left to send, so the payment's record is closed. This reads wallets that
// say so by an error (go-wallet-toolbox: "transaction status not found").
// A wallet-toolbox wallet in TypeScript (BSV Desktop) returns no error and
// the status "failed", which purse.Send reports as ErrSendFailed.
func walletForgot(err error) bool {
	s := strings.ToLower(err.Error())
	for _, w := range []string{"not found", "unknown reference", "no such action", "already sent", "already broadcast"} {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// knownOnChain reports whether the chain view holds txid, in a mempool or
// mined: its own answer where it has one, else whether it serves the
// transaction.
func knownOnChain(ctx context.Context, c nodeapi.Chain, txid string) (bool, error) {
	if k, ok := c.(nodeapi.KnownSource); ok {
		if known, err := k.Known(ctx, txid); err == nil {
			return known, nil
		}
	}
	_, err := c.TxRaw(ctx, txid)
	switch {
	case err == nil:
		return true, nil
	case nodeapi.IsNotFound(err):
		return false, nil
	}
	return false, err
}

// payTimeout bounds a call to the home's own wallet for a payment: a
// desktop wallet waits on its user to approve the spend.
const payTimeout = 5 * time.Minute

// openPayWallet reaches the home's own wallet for a payment. Tests replace
// it.
var openPayWallet = func(originator, url string) (wallet.Interface, error) {
	return jsonwallet.Open(originator, url, payTimeout)
}

// externalWay pays through the home's own wallet (config key wallet): the
// wallet picks the coins, pays the fee and keeps the change, and
// purse.External holds it to the purse's rules (one P2PKH output of at
// most maxSats, a bounded fee). The wallet holds the payment unsent until
// the host has had it, then sends it; the home records it as open in
// between, and a payment a run that stopped left open is let go here, so
// the coins it holds are the wallet's again.
//
// Why: a home whose key is in a wallet of its own has no pool of its own to
// pay from, and the wallet it already trusts with its key can pay.
func (g *global) externalWay(ctx context.Context, h *home, maxSats uint64) (*payWay, error) {
	if h.e.Wire == "" {
		return nil, usage("a priced question pays through the home's embedded wallet or a wallet of its own (config key wallet), and this home has neither")
	}
	w, err := openPayWallet(g.cfg.Originator, h.e.Wire)
	if err != nil {
		return nil, usage("wallet %s: %v", h.e.Wire, err)
	}
	ext := &purse.External{Interface: w, Originator: g.cfg.Originator, MaxPay: maxSats,
		Record: func(ref []byte, txid string, open bool) error {
			if h.st.OpenPayment(hex.EncodeToString(ref), txid, open) {
				return h.st.Save()
			}
			return nil
		}}
	var chain nodeapi.Chain
	if g.cfg.Chain != "" {
		if c, err := g.chainView(); err == nil {
			chain = c
		}
	}
	g.recoverOpen(ctx, h, w, ext, chain)
	return &payWay{
		w: ext,
		keep: func(res *wallet.CreateActionResult) (*transaction.Transaction, error) {
			var kerr error
			var tx *transaction.Transaction
			if res == nil || len(res.Tx) == 0 {
				kerr = purse.ErrNoTransaction
			} else if _, tx, _, kerr = guard.ParseBEEF(res.Tx, guard.DefaultBound); kerr != nil || tx == nil {
				kerr = fmt.Errorf("the wallet's payment is not a BEEF with its subject: %v", kerr)
			}
			if kerr == nil {
				return tx, nil
			}
			// It is not returned to the SDK, so no host has it: let it go
			// now rather than leave its coins reserved until the next
			// priced question.
			if rerr := ext.RefundContext(ctx); rerr != nil {
				g.say("the wallet's payment was not used, and it was not let go (%s): it is let go at the next priced question", firstLine(rerr.Error()))
			}
			return nil, kerr
		},
		// The wallet sends it (sendWith) and tracks it and its change.
		send: func(ctx context.Context, _ *transaction.Transaction) error {
			_, err := ext.SettleContext(ctx)
			return err
		},
		chain: chain, poll: poll,
		done: func() {},
	}, nil
}

// paidBase is the host a priced question goes to: -at, else paid_host.
func (g *global) paidBase(at string) (string, error) {
	base := at
	if base == "" {
		base = g.cfg.PaidHost
	}
	if base == "" {
		return "", usage("no host to ask: set paid_host (or -at) to the host's terms route base URL")
	}
	return base, checkOrigin(base)
}

// ask asks a host's terms route one question of a priced class (spec
// section 10.3): over BRC-104, answered 402 with the price, and asked again
// with a BRC-29 payment to the host from this home's pool (BRC-105) as
// output 0, which the host records and its payee settles. A price over
// maxSats is not paid; a host that prices nothing answers at no price. It
// returns what was paid, answered or not: a payment that left this process
// is made.
func (g *global) ask(ctx context.Context, h *home, hc chaintracker.ChainTracker, base string, q vread.Query, maxSats uint64) ([]lookup.Output, uint64, error) {
	return g.askWithin(ctx, h, hc, base, q, maxSats, "-max-sats")
}

// askWithin is ask for a caller whose bound on this question may be another
// flag's: bound names it, for the refusal of a price over maxSats.
func (g *global) askWithin(ctx context.Context, h *home, hc chaintracker.ChainTracker, base string, q vread.Query, maxSats uint64, bound string) ([]lookup.Output, uint64, error) {
	raw, _ := json.Marshal(q)
	qq, err := secrec.ParseQuery(raw)
	if err != nil {
		return nil, 0, usage("the question breaks the class rules: %v", err)
	}
	if qq.Class.Free {
		return nil, 0, usage("%s is a free class: it is never asked at a price", qq.Class.Name)
	}
	way, err := g.payWay(ctx, h, hc, maxSats)
	if err != nil {
		return nil, 0, err
	}
	defer way.done()
	once := &oncePurse{Wallet: way.w, keep: way.keep}
	body, _ := json.Marshal(lookup.Question{Service: secrec.LookupService, Query: q})
	hw := &heldpay.Tap{}
	af := clients.New(once, clients.WithoutLogging(), clients.WithHttpClient(&http.Client{Timeout: g.cfg.Timeout, Transport: hw}))
	resp, ferr := af.Fetch(ctx, strings.TrimRight(base, "/")+"/lookup", &clients.SimplifiedFetchRequestOptions{
		Method: http.MethodPost, Headers: map[string]string{"content-type": "application/json"}, Body: body})
	if once.tx != nil && heldWhy(hw) != "" {
		g.hostAccepted(h, once.tx)
		// The host took the payment and holds it for confirmation: once it
		// is mined, the same payment, sent again, buys the answer.
		resp, ferr = g.sendHeldAgain(ctx, way, once.tx, hw, resp, ferr, func(payment string) (*http.Response, error) {
			return af.Fetch(ctx, strings.TrimRight(base, "/")+"/lookup", &clients.SimplifiedFetchRequestOptions{
				Method: http.MethodPost, Headers: map[string]string{"content-type": "application/json", "x-bsv-payment": payment}, Body: body})
		})
	}
	var ans []byte
	status, paid, payee := 0, "", ""
	if ferr == nil {
		defer func() { _ = resp.Body.Close() }()
		status, paid, payee = resp.StatusCode, resp.Header.Get("x-bsv-payment-satoshis-paid"), resp.Header.Get("x-bsv-auth-identity-key")
		ans, ferr = io.ReadAll(io.LimitReader(resp.Body, limits.MaxAnswer+1))
		if ferr == nil && len(ans) > limits.MaxAnswer {
			ferr = fmt.Errorf("the answer is over %d bytes and is not read", limits.MaxAnswer)
		}
	}
	answered := ferr == nil && status == http.StatusOK
	if once.tx != nil && answered {
		g.hostAccepted(h, once.tx)
	}
	switch {
	case once.tx == nil:
		// No payment was made: there is nothing to keep.
	case answered && paid != "":
		_, _ = fmt.Fprintf(g.paidTo(), "paid %s sat to %s in %s for %s, broadcast by the host for its payee to settle\n", termsafe.Abbrev(paid),
			termsafe.Abbrev(payee), once.tx.TxID(), qq.Class.Name)
		g.sendPayment(ctx, way, once.tx)
	default:
		// A payment was handed to the host and the host did not answer for
		// it. Its coins are NOT given back to the pool: the host holds a
		// valid transaction that spends them, and a coin spent again would
		// make this home's next transaction a double spend. The payment is
		// kept as made.
		g.say("a payment of this home's, %s, was sent to %s and the question was not answered: it left this process, so it is kept as made and its coins are not reused; the host's payee can still settle it", once.tx.TxID(), base)
		g.sendPayment(ctx, way, once.tx)
	}
	switch {
	case once.tx != nil && heldWhy(hw) != "":
		return nil, once.sats, incomplete("%s at %s: the host broadcast payment %s and holds it for confirmation: %s", qq.Class.Name, base, once.tx.TxID(), termsafe.Abbrev(heldWhy(hw)))
	case errors.Is(ferr, errPaidOnce) || (ferr == nil && status == http.StatusPaymentRequired && once.tx != nil):
		return nil, once.sats, refused("%s at %s: the host asked for a payment again after one was sent; one question is paid for once", qq.Class.Name, base)
	case ferr != nil:
		return nil, once.sats, fmt.Errorf("%s at %s: %w", qq.Class.Name, base, payWords(ferr, maxSats, bound))
	case status != http.StatusOK:
		return nil, once.sats, fmt.Errorf("%s at %s: status %d: %s", qq.Class.Name, base, status, termsafe.Abbrev(firstLine(string(ans))))
	}
	var a lookup.Answer
	if err := json.Unmarshal(ans, &a); err != nil || a.Type != lookup.TypeOutputList {
		return nil, once.sats, fmt.Errorf("%s at %s: the answer is not an output-list", qq.Class.Name, base)
	}
	return a.Outputs, once.sats, nil
}

// errPaidOnce refuses a second payment for one question.
var errPaidOnce = errors.New("one question is paid for once")

// oncePurse is a purse that pays once, and records what it pays before it
// is sent. The SDK's AuthFetch answers every 402 with a new payment,
// several times over: a host that keeps answering 402 would be handed a
// signed payment each time, and each is a transaction it can broadcast.
// One question is one payment. And the SDK sends a payment as soon as the
// wallet returns it, so the wallet is where it must be recorded: once the
// action returns, the payment is made, its coin spent and its change in the
// pool, whatever the host then answers.
type oncePurse struct {
	purse.Wallet
	// keep makes the payment the wallet answered this home's: recorded
	// before it is returned to the SDK, which sends it.
	keep func(res *wallet.CreateActionResult) (*transaction.Transaction, error)
	// tx is the payment made, and sats what it pays the host.
	tx   *transaction.Transaction
	sats uint64
}

// CreateAction makes the one payment and records it, and refuses any after
// it.
func (o *oncePurse) CreateAction(ctx context.Context, args wallet.CreateActionArgs, originator string) (*wallet.CreateActionResult, error) {
	if o.tx != nil {
		return nil, errPaidOnce
	}
	res, err := o.Wallet.CreateAction(ctx, args, originator)
	if err != nil {
		return nil, err
	}
	tx, err := o.keep(res)
	if err != nil {
		return nil, err
	}
	o.tx, o.sats = tx, args.Outputs[0].Satoshis
	return res, nil
}

// budget is what a command that asks several priced questions may pay: at
// most per for one question, and at most total for all of them. A host
// sets its own prices and its own pages; the command sets what they may
// add up to.
type budget struct {
	per, total, spent uint64
}

// next is the most the next question may be paid, or an error once the
// total is spent.
func (b *budget) next() (uint64, error) {
	if b.spent >= b.total {
		return 0, fmt.Errorf("this command has paid %d sat, its budget (-budget): it pays for no further question", b.spent)
	}
	return min(b.per, b.total-b.spent), nil
}

// bound names the flag that sets what next answers: the price of one
// question, or what is left of the budget when that is less.
func (b *budget) bound() string {
	if b.total-min(b.spent, b.total) < b.per {
		return "what is left of -budget"
	}
	return "-max-sats"
}

func (b *budget) paid(sats uint64) { b.spent += sats }

// checkOrigin refuses a terms base that is not an origin (spec section
// 10.3): the terms document, the BRC-104 handshake and the priced /lookup
// all sit at the root of the origin.
func checkOrigin(base string) error {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return usage("%q is not an origin: the terms route is at the root of its own origin, where BRC-104 shakes hands (docs/host.md)", termsafe.Abbrev(base))
	}
	return nil
}

// payWords puts a refusal of the purse in this command's words. The library
// names no flag and no config key; the command that set them does.
func payWords(err error, maxSats uint64, bound string) error {
	switch {
	case errors.Is(err, purse.ErrOverMaxPay):
		return fmt.Errorf("%w: more than the %d this command may pay (%s)", err, maxSats, bound)
	case errors.Is(err, purse.ErrNoNode):
		return fmt.Errorf("%w (config key chain)", err)
	case errors.Is(err, purse.ErrNoSettler):
		return fmt.Errorf("%w (config key settle)", err)
	case errors.Is(err, purse.ErrNotMined):
		return fmt.Errorf("%w; run the command again to take it into the pool once it is", err)
	}
	return err
}

const termsHelp = `usage: bsecret terms [URL]

Fetch and print a host's terms document (spec section 10.3) from the base
URL of its ls_bsecret, an origin with no path (default the configured
paid_host): the classes it prices and the price of one question of each. A
host that serves none charges for nothing. The document is informative: the
402 is what a client pays against, and a free class is never paid for,
whatever a document says.`

func cmdTerms(ctx context.Context, g *global, args []string) error {
	fs := g.flagSet("terms", termsHelp)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return usage("terms [URL]")
	}
	at := ""
	if len(pos) == 1 {
		at = pos[0]
	}
	base, err := g.paidBase(at)
	if err != nil {
		return err
	}
	t, err := vread.FetchTerms(ctx, termsClient(g.cfg.Timeout), base)
	if errors.Is(err, vread.ErrNoTerms) {
		_, _ = fmt.Fprintf(g.stdout, "%s serves no terms document: it charges for nothing\n", base)
		return nil
	}
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(g.stdout, "service %s, terms %d\n", field(t.Service), t.Terms)
	for _, c := range t.Classes {
		cls := slices.IndexFunc(secrec.Classes, func(x secrec.Class) bool { return x.Name == c.Class })
		switch {
		case cls < 0:
			continue
		case secrec.Classes[cls].Free:
			_, _ = fmt.Fprintf(g.stdout, "%-14s FREE CLASS WITH A PRICE (%d sat): outside the specification; never paid\n", c.Class, c.Satoshis)
		default:
			_, _ = fmt.Fprintf(g.stdout, "%-14s %d sat a question\n", c.Class, c.Satoshis)
		}
	}
	return nil
}

const historyHelp = `usage: bsecret history <name> [-after VERSION] [-at URL] [-max-sats N]

Ask a host the priced history question (spec section 10.3): the carriers
it holds for every version of a secret, one page. It is asked at the host's
terms route (-at, default the configured paid_host) over BRC-104
authentication; the host answers 402 with its price, and the question is
asked again with a BRC-29 payment to the host from this home's pool
(BRC-105). The payment's change is spendable by this home's next payment at
once, up to 16 unmined in a row. A price over -max-sats is not paid. Every
carrier answered is verified against this home's headers, and held to the
token of the vault that listed it. The free version class gives the same
carriers one version at a time (bsecret get -version N).

A version listed here is one the host still holds: it is what a member of
that version's epoch, removed since or not, can still fetch and open.`

func cmdHistory(ctx context.Context, g *global, args []string) error {
	fs := g.flagSet("history", historyHelp)
	at := fs.String("at", "", "the host's terms route base URL (default paid_host)")
	after := fs.String("after", "", "the page after this version")
	maxSats := fs.Uint64("max-sats", limits.DefaultMaxPrice, "the most one question is paid")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || secrec.CheckSecretName(pos[0]) != nil {
		return usage("history <name>")
	}
	base, err := g.paidBase(*at)
	if err != nil {
		return err
	}
	t, err := g.readTarget(ctx, true)
	if err != nil {
		return err
	}
	h, err := g.openHome()
	if err != nil {
		return err
	}
	defer h.close()
	o, err := g.open(ctx, t, h.st)
	if err != nil {
		return err
	}
	id, _ := secrec.SecretID(t.vault, pos[0])
	q := vread.Query{"crypt": t.crypt, "history": t.orgHex, "vault": t.vaultHex(), "secret": hex.EncodeToString(id[:])}
	if *after != "" {
		q["after"] = *after
	}
	outs, _, err := g.ask(ctx, h, t.rd.Headers, base, q, *maxSats)
	if err != nil {
		return err
	}
	var bad error
	for _, out := range outs {
		car, err := t.rd.Carrier(ctx, out.Beef, t.crypt)
		if err == nil && (car.Carrier.Secret.ID != id || car.Carrier.Secret.Vault != t.vault) {
			err = errors.New("another secret's carrier")
		}
		if err != nil {
			g.say("REFUSED an answered carrier (%s): %v", secrec.Reason(err), err)
			bad = refused("the host answered a carrier that does not verify; it is not shown")
			continue
		}
		rec := car.Carrier.Secret
		listed := "not listed by any token of the vault"
		for _, tok := range o.chain.Tokens[:o.chain.Usable()] {
			if secrec.CheckListed(tok.Token.Vault, rec) == nil {
				listed = fmt.Sprintf("listed at seq %d, height %d", tok.Seq(), tok.Height)
			}
		}
		_, _ = fmt.Fprintf(g.stdout, "version %d  %s  epoch %d  label %s  %d bytes: %s\n", rec.Version, car.Txid, rec.Epoch, rec.Label, rec.Length, listed)
	}
	g.say("%d carrier(s) of %s held by %s", len(outs), pos[0], base)
	if bad != nil {
		return bad
	}
	return h.st.Save()
}
