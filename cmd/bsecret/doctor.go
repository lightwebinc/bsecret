package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/lightwebinc/bcommon/bstoreclient"
	"github.com/lightwebinc/bcommon/nodeapi"

	"github.com/lightwebinc/borg/hostclient"

	"github.com/lightwebinc/bsecret/internal/config"
	"github.com/lightwebinc/bsecret/internal/engine"
	"github.com/lightwebinc/bsecret/internal/limits"
	"github.com/lightwebinc/bsecret/internal/secrec"
	"github.com/lightwebinc/bsecret/internal/state"
	"github.com/lightwebinc/bsecret/internal/vread"
)

const doctorHelp = `usage: bsecret doctor

Report the home (identity, pool, funding trees, a funding tree signed and
not yet recorded as minted, the vaults it owns, any transition in flight,
what is persisted and not yet published) and whether
the configured node, header source, hosts, hall hosts and priced host
answer. Reads only: it publishes nothing and spends nothing. What a vault
owes its group is 'bsecret due'.`

func cmdDoctor(ctx context.Context, g *global, args []string) error {
	fs := g.flagSet("doctor", doctorHelp)
	if pos, err := parse(fs, args); err != nil {
		return err
	} else if len(pos) > 0 {
		return usage("doctor takes no arguments")
	}
	out := g.stdout
	_, _ = fmt.Fprintf(out, "home        %s\n", g.cfg.Home)
	_, _ = fmt.Fprintf(out, "network     %s\n", g.cfg.Network)
	if g.cfg.Crypt != "" {
		_, _ = fmt.Fprintf(out, "crypt       %s\n", field(g.cfg.Crypt))
	} else {
		_, _ = fmt.Fprintln(out, "crypt       not configured")
	}
	var tip uint32
	if g.cfg.Chain == "" {
		_, _ = fmt.Fprintln(out, "chain       not configured (chain): no spend source, so no writer evidence, and a reader cannot say a token is the latest")
	} else if _, err := g.chainView(); err != nil {
		_, _ = fmt.Fprintf(out, "chain       %s: %v\n", g.cfg.Chain, firstLine(err.Error()))
	} else {
		_, _ = fmt.Fprintf(out, "chain       %s\n", g.cfg.Chain)
	}
	if u := g.cfg.AssetURL(); u != "" {
		if h, err := (&nodeapi.Asset{Base: u, Client: httpClient}).BestHeader(ctx); err != nil {
			_, _ = fmt.Fprintf(out, "node        %s: %v\n", u, firstLine(err.Error()))
		} else {
			tip = h.Height
			_, _ = fmt.Fprintf(out, "node        %s tip %d\n", u, h.Height)
		}
	} else if hc, err := g.headerClient(); err == nil {
		if n, err := hc.CurrentHeight(ctx); err == nil {
			tip = n
		}
	}
	if e, err := g.openWallet(); err != nil {
		_, _ = fmt.Fprintf(out, "identity    absent (%v)\n", err)
	} else {
		_, _ = fmt.Fprintf(out, "identity    %s\n", e.Signer().IdentityHex())
		if e.Wire != "" {
			_, _ = fmt.Fprintf(out, "wallet      %s: a wallet of its own holds the key, and answers\n", e.Wire)
		}
		_, _ = fmt.Fprintf(out, "pool        %d output(s), %d sat", e.Pool.Count(), e.Pool.Balance())
		if tip > 0 {
			// Coinbase short of its maturity. Change held until its
			// transaction mines is not spendable either, and has a line
			// of its own below.
			immature := 0
			for _, o := range e.Pool.Immature(tip) {
				if !o.Unproven {
					immature++
				}
			}
			_, _ = fmt.Fprintf(out, ", %d immature", immature)
		}
		if n := len(e.Pool.UnprovenTxids()); n > 0 {
			_, _ = fmt.Fprintf(out, ", change from %d transaction(s) held until mined", n)
		}
		_, _ = fmt.Fprintln(out)
		if st, err := state.Load(g.cfg.Home, e.Signer().IdentityHex()); err != nil {
			_, _ = fmt.Fprintf(out, "state       UNREADABLE: %v\n", err)
		} else {
			doctorState(out, st)
		}
	}
	if g.cfg.HeaderURL == "" {
		_, _ = fmt.Fprintln(out, "headers     NOT CONFIGURED (nothing can be verified)")
	} else if hc, err := g.headerClient(); err == nil {
		if n, err := hc.CurrentHeight(ctx); err != nil {
			_, _ = fmt.Fprintf(out, "headers     %s: %v\n", g.cfg.HeaderURL, firstLine(err.Error()))
		} else {
			_, _ = fmt.Fprintf(out, "headers     %s tip %d\n", g.cfg.HeaderURL, n)
		}
	}
	_, arcade, _ := g.settler()
	if f, from, err := g.feesFrom(ctx, arcade); err == nil {
		_, _ = fmt.Fprintf(out, "fee         %s, floor %d sat (%s)\n", feeRate(f), f.Floor, from)
	} else if g.cfg.Fee.Source != "" {
		_, _ = fmt.Fprintf(out, "fee         %s policy: %v\n", g.cfg.Fee.Source, firstLine(err.Error()))
	}
	switch {
	case g.cfg.Mode == config.ModeUnicast:
		need, err := config.Need(g.cfg.Quorum, len(g.cfg.Hosts))
		if err != nil {
			_, _ = fmt.Fprintf(out, "mode        unicast: %v\n", err)
		} else {
			_, _ = fmt.Fprintf(out, "mode        unicast: every object to each of %d host(s); a carrier published once %d take it (quorum %s), a token or sweep once all do\n", len(g.cfg.Hosts), need, g.cfg.Quorum)
		}
	case g.cfg.Facade != "":
		_, _ = fmt.Fprintf(out, "mode        plane\nfacade      %s\n", g.cfg.Facade)
	default:
		_, _ = fmt.Fprintln(out, "mode        plane\nfacade      not configured")
	}
	if g.cfg.Settle != "" {
		_, _ = fmt.Fprintf(out, "settle      %s\n", g.cfg.Settle)
	} else {
		_, _ = fmt.Fprintln(out, "settle      not configured")
	}
	if len(g.cfg.Content) > 0 {
		_, _ = fmt.Fprintf(out, "content     %s (a reader fetches at most %d bytes)\n", strings.Join(g.cfg.Content, ", "), g.cfg.MaxFetch)
		for _, src := range g.cfg.Content {
			if !strings.HasPrefix(src, config.BstorePrefix) {
				continue
			}
			if endpoint, _, err := config.ParseBstore(src); err == nil {
				if u, err := url.Parse(endpoint); err == nil && u.Scheme == "http" && !bstoreclient.Loopback(u.Hostname()) {
					if g.cfg.BstoreInsecure {
						_, _ = fmt.Fprintf(out, "bstore      WARNING: %s is plain http (bstore_insecure = true): ciphertext and signed requests travel in the clear\n", endpoint)
					} else {
						_, _ = fmt.Fprintf(out, "bstore      NOT USABLE: %s is plain http to a host that is not loopback; use https, or set bstore_insecure = true\n", endpoint)
					}
				}
			}
		}
		for _, src := range g.cfg.Content {
			if strings.HasPrefix(src, config.BstorePrefix) {
				if g.cfg.BstoreAccessKey == "" || g.cfg.BstoreSecretFile == "" {
					_, _ = fmt.Fprintln(out, "bstore      NOT USABLE: a bstore source needs bstore_access_key and bstore_secret_file")
				} else {
					_, _ = fmt.Fprintf(out, "bstore      access key %s, secret in %s\n", g.cfg.BstoreAccessKey, g.cfg.BstoreSecretFile)
					if _, err := vread.ReadSecretFile(g.cfg.BstoreSecretFile); err != nil {
						_, _ = fmt.Fprintf(out, "bstore      WARNING: %v\n", err)
					}
				}
				break
			}
		}
	} else {
		_, _ = fmt.Fprintf(out, "content     not configured: a secret over the inline bound of %d bytes of ciphertext can be neither written nor read\n", secrec.MaxInline)
	}
	for _, h := range g.cfg.Hosts {
		_, _ = fmt.Fprintf(out, "host        %s %s\n", h, ping(ctx, h, g.cfg.Timeout))
	}
	for _, h := range g.cfg.HallHosts {
		_, _ = fmt.Fprintf(out, "hall host   %s %s\n", h, pingHall(ctx, g, h))
	}
	if g.cfg.PaidHost != "" {
		t, err := vread.FetchTerms(ctx, termsClient(g.cfg.Timeout), g.cfg.PaidHost)
		switch {
		case errors.Is(err, vread.ErrNoTerms):
			_, _ = fmt.Fprintf(out, "paid host   %s prices nothing\n", g.cfg.PaidHost)
		case err != nil:
			_, _ = fmt.Fprintf(out, "paid host   %s: %v\n", g.cfg.PaidHost, firstLine(err.Error()))
		default:
			_, _ = fmt.Fprintf(out, "paid host   %s serves terms (%d priced class(es))\n", g.cfg.PaidHost, len(t.Classes))
		}
	}
	return nil
}

// pingHall asks a hall's host a question it must refuse.
func pingHall(ctx context.Context, g *global, base string) string {
	ctx, cancel := context.WithTimeout(ctx, g.cfg.Timeout)
	defer cancel()
	c := &hostclient.Client{Base: base}
	_, err := c.Ask(ctx, hostclient.Question{})
	switch {
	case err == nil || errors.Is(err, hostclient.ErrHost):
		return "answering"
	case strings.Contains(err.Error(), "status 5"):
		return "answering with an ERROR (" + firstLine(err.Error()) + ")"
	}
	return "NOT ANSWERING: " + firstLine(err.Error())
}

// doctorState reports the home's state.
func doctorState(out io.Writer, st *state.State) {
	for _, kind := range state.TreeKinds {
		ts := st.Trees[kind]
		if ts == nil || ts.Tree == nil {
			_, _ = fmt.Fprintf(out, "tree        %s: none yet\n", kind)
			continue
		}
		_, _ = fmt.Fprintf(out, "tree        %s: %s %d of %d left\n", kind, ts.Tree.Txid, ts.Tree.Remaining(), ts.Tree.Count)
	}
	// Every record of a tree signed and not yet adopted: one the node has
	// yet to be asked about, and one found on the chain, or minted ahead,
	// that waits for the current tree to run out.
	for _, p := range st.PendingTrees {
		if a := st.MintedAhead(p.Tree.Txid); a != nil {
			_, _ = fmt.Fprintf(out, "tree        %s: %s minted ahead, %d of %d left; it is switched to when the current tree runs out\n", field(p.Kind), p.Tree.Txid, a.Remaining(), a.Count)
			continue
		}
		line := fmt.Sprintf("tree        %s: %s signed for coin %s and not recorded as minted; the next command that publishes asks the node what became of it", field(p.Kind), p.Tree.Txid, p.Coin.Outpoint())
		if p.ReturnedOnce {
			line += " (asked once: the node did not know it, and its coin went back to the pool)"
		}
		_, _ = fmt.Fprintln(out, line)
	}
	for i := range st.Vaults {
		v := &st.Vaults[i]
		line := fmt.Sprintf("vault       %s %s in %s: ", v.ID, field(v.Name), v.Crypt)
		if recs, err := engine.Records(v); err != nil || len(recs) == 0 {
			line += "no token yet"
		} else {
			last := recs[len(recs)-1]
			line += fmt.Sprintf("seq %d, epoch %d, %d secret(s), %d stale, %s", last.Seq, last.Epoch, last.Count, last.Stale, anchorName(last.Anchor))
			if last.Stale > 0 {
				line += "; IN DEBT (bsecret rotate)"
			}
		}
		unlisted := 0
		for j := range v.Versions {
			if x := &v.Versions[j]; !x.Listed && x.Swept == "" {
				unlisted++
			}
		}
		if unlisted > 0 {
			line += fmt.Sprintf("; %d version(s) published and not listed", unlisted)
		}
		_, _ = fmt.Fprintln(out, line)
		if p := v.Pending; p != nil {
			_, _ = fmt.Fprintf(out, "transition  %s %s persisted and not yet mined; the next command finishes it\n", field(p.What), p.Txid)
		}
	}
	for _, p := range st.Outbox {
		_, _ = fmt.Fprintf(out, "outbox      %s %s persisted and not confirmed published; the next command publishes it\n", p.Kind, p.Txid)
	}
	if sw := st.InFlight(); sw != nil {
		_, _ = fmt.Fprintf(out, "sweep       %s in flight; the next command finishes it\n", sw.Txid)
	}
	for _, sw := range st.Sweeps {
		if sw.Failed != "" {
			_, _ = fmt.Fprintf(out, "sweep       %s FAILED: %s; it retracts nothing\n", sw.Txid, field(sw.Failed))
		}
	}
	if n := len(st.Commitments); n > 0 {
		_, _ = fmt.Fprintf(out, "commitments %d content key commitment(s) recorded: none is ever published again\n", n)
	}
	if n := len(st.Payments); n > 0 {
		_, _ = fmt.Fprintf(out, "payments    the change of %d unmined payment(s) of this home's is spendable by its next payment, up to %d unmined in a row\n", n, limits.MaxUnminedPayments)
	}
}
