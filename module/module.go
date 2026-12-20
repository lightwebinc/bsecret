package module

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/headers"
	bmodule "github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/replay"
	"github.com/lightwebinc/bcommon/termsroute"

	"github.com/lightwebinc/bsecret/internal/secrec"
	"github.com/lightwebinc/bsecret/internal/vread"
)

// Name is the module's name, as a host's module list names it.
const Name = "bsecret"

// PruneEvery is how often retention runs; TickEvery how often the
// background tick runs (the payment watch; retention every PruneEvery).
const (
	PruneEvery = time.Hour
	TickEvery  = 30 * time.Second
)

// Build is the version the host logs ("bsecret module mounted ...
// build="): the bsecret module version the binary carries, read from its
// build information, so every host that links the module reports it
// without stamping it. A binary may still set it; a test binary, which
// builds the module as its main module, keeps "unversioned".
var Build = buildVersion()

// modulePath is this module's path, as a host's build information lists it.
const modulePath = "github.com/lightwebinc/bsecret"

func buildVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		return depVersion(bi.Deps)
	}
	return "unversioned"
}

// depVersion is the bsecret dependency's path and version, or
// "unversioned" when it is not among deps or carries no version. A
// replaced module is marked "(replaced)": a replacement by a directory
// carries no version of its own (none, or "(devel)"), so the version shown
// is the one go.mod requires, which the directory need not be; a
// replacement by another module shows that module's version. When this
// module is the binary's main module (its own tests), it is not among
// deps, and Build is "unversioned".
func depVersion(deps []*debug.Module) string {
	for _, d := range deps {
		if d.Path != modulePath {
			continue
		}
		if d.Replace != nil {
			v := d.Replace.Version
			if v == "" || v == "(devel)" {
				v = d.Version
			}
			if v == "" || v == "(devel)" {
				return "unversioned"
			}
			return d.Path + " " + v + " (replaced)"
		}
		if d.Version != "" && d.Version != "(devel)" {
			return d.Path + " " + d.Version
		}
	}
	return "unversioned"
}

// groupReader, when set, is the private gate's reader in place of the one
// Mount builds from the configuration: a test's governor lives on a chain of
// its own (testhost.Borg). Nothing outside tests sets it.
var groupReader GroupReader

// BorgMemoryFile is the file, in BSECRET_STATE_DIR, of what the private gate's borg
// reader has verified: the walk it held of each governor and the highest
// gseq and epoch of each group. Kept across restarts, so that hosts cannot
// answer a restarted host a governor from before a member was removed.
const BorgMemoryFile = "borg-memory.json"

// Mounted is the module for one configuration: the contract's Module, the
// lookup service, and what Start runs.
type Mounted struct {
	Module bmodule.Module
	LS     *Service
	// Members is who the private crypts are served to, when there are any.
	Members *Members
	// Front is the terms route, when configured.
	Front   *Front
	config  *Config
	host    bmodule.Host
	ledger  *termsroute.Ledger
	journal Journal
}

// Front is the terms route and where it listens.
type Front struct {
	*termsroute.Front
	Addr string
}

// chainView is the configured node view as a replay's chain source (the
// parent of a vault's first token, which no host keeps): the node's asset
// API (BSECRET_ASSET_URL), else WhatsOnChain (BSECRET_CHAIN), else none.
func chainView(a termsroute.AcceptConfig) replay.TreeSource {
	switch {
	case a.AssetURL != "":
		return &nodeapi.Asset{Base: a.AssetURL, Client: &http.Client{Timeout: 30 * time.Second}}
	case a.Chain != "":
		if woc, err := nodeapi.NewWoC(a.Chain, a.WocKey); err == nil {
			return woc
		}
	}
	return nil
}

// Mount builds the module for c. overlayTopics is OVERLAY_TOPICS, when
// known; journal replaces the state directory's, hdrs the configured
// header source and now the host's clock, for tests.
func Mount(host bmodule.Host, c *Config, overlayTopics []string, journal Journal, hdrs chaintracker.ChainTracker, now func() time.Time) (*Mounted, error) {
	names := map[string]bool{}
	for _, crypt := range c.Crypts {
		names[secrec.Topic(crypt)] = true
	}
	for _, t := range overlayTopics {
		if strings.HasPrefix(t, secrec.TopicPrefix) && !names[t] {
			return nil, fmt.Errorf("OVERLAY_TOPICS names %s but BSECRET_CRYPTS does not configure it; it would be admitted by the default manager", t)
		}
	}
	m := host.Metrics()
	for _, kind := range AdmitKinds {
		m.Preset("bsecret_admitted_total", map[string]string{"kind": kind})
		m.Preset("bsecret_admitted_repeats_total", map[string]string{"kind": kind})
	}
	for _, reason := range Reasons {
		m.Preset("bsecret_refused_total", map[string]string{"reason": reason})
	}
	for _, status := range TokenStatuses {
		m.Preset("bsecret_token_status_total", map[string]string{"status": status})
	}
	for _, why := range []string{"evidence", "retention", "table"} {
		m.Preset("bsecret_dropped_total", map[string]string{"why": why})
	}
	m.Preset("bsecret_retractions_total", nil)
	m.Preset("bsecret_equivocations_total", nil)
	m.Preset("bsecret_journal_lines_total", nil)
	m.Preset("bsecret_journal_wait_seconds_total", nil)
	for _, result := range []string{"ok", "error"} {
		m.Preset("bsecret_journal_syncs_total", map[string]string{"result": result})
	}
	m.Preset("bsecret_journal_sync_seconds_total", nil)
	priced := map[string]bool{}
	for name, p := range c.Prices {
		if p > 0 {
			priced[name] = true
		}
	}
	if hdrs == nil {
		hdrs = headers.New(c.HeadersURL)
	}
	if now == nil {
		now = time.Now
	}
	if journal == nil {
		fj, err := NewFileJournal(c.StateDir)
		if err != nil {
			return nil, err
		}
		fj.SyncEvery = c.JournalSync
		fj.OnSync = journalSyncs(host)
		journal = fj
	}
	var members *Members
	ls, err := NewService(Options{Crypts: c.Crypts, Host: host, Journal: journal, Priced: priced, RetentionDays: c.RetentionDays, UnheldHours: c.UnheldHours,
		SpendTable: c.SpendTable, Headers: hdrs, Now: now, Trees: chainView(c.Accept), MaxBEEF: c.MaxBEEF, MaxSweepInputs: c.MaxSweepInputs,
		Access: func(ctx context.Context, crypt string) error {
			if members == nil {
				return nil
			}
			return members.Check(ctx, crypt)
		}})
	if err != nil {
		return nil, err
	}
	if len(c.Private) > 0 {
		gr := groupReader
		if gr == nil {
			hc, ok := hdrs.(*headers.Client)
			if !ok {
				return nil, errors.New("BSECRET_PRIVATE: borg's reader needs the configured header source (BSECRET_HEADERS_URL)")
			}
			chain, err := nodeapi.ParseChain(c.ChainSpec(), nodeapi.ChainOptions{WoCKey: c.Accept.WocKey, Headers: hc})
			if err != nil {
				return nil, fmt.Errorf("the chain view %s: %v", c.ChainSpec(), err)
			}
			hdr := vread.HeaderChain{Client: hc}
			mem, err := vread.OpenFileMemory(filepath.Join(c.StateDir, BorgMemoryFile))
			if err != nil {
				return nil, err
			}
			gs := &vread.Groups{Bases: c.HallURLs, Spends: vread.NodeSpends(chain, hdr), Headers: hdr}
			gs.Remember(mem)
			gr = gs
		}
		members = NewMembers(MembersOptions{Crypts: c.Private, Governors: ls.GovernorsOf, Groups: gr, Host: host, TTL: c.MemberTTL, Now: now})
		m.Gauge("bsecret_private_crypts", func() float64 { return float64(len(c.Private)) })
		m.Gauge("bsecret_private_members_known", func() float64 { return float64(members.Size()) })
	}
	m.Gauge("bsecret_crypts", func() float64 { return float64(len(c.Crypts)) })
	m.Gauge("bsecret_vaults", func() float64 { return float64(ls.Counts().Vaults) })
	m.Gauge("bsecret_tokens", func() float64 { return float64(ls.Counts().Tokens) })
	m.Gauge("bsecret_tokens_pending", func() float64 { return float64(ls.Counts().PendingTokens) })
	m.Gauge("bsecret_carriers", func() float64 { return float64(ls.Counts().Carriers) })
	m.Gauge("bsecret_sweeps", func() float64 { return float64(ls.Counts().Sweeps) })
	m.Gauge("bsecret_outpoint_rows", func() float64 { return float64(ls.Counts().Rows) })
	m.Gauge("bsecret_spend_table", func() float64 { return float64(ls.Counts().Table) })
	topics := map[string]bmodule.TopicManager{}
	for _, crypt := range c.Crypts {
		tm, err := NewTopicManager(secrec.Topic(crypt), host, hdrs, c.MaxBEEF, c.MaxSweepInputs)
		if err != nil {
			return nil, err
		}
		topics[secrec.Topic(crypt)] = tm
	}
	out := &Mounted{Module: bmodule.Module{Topics: topics, Lookups: map[string]bmodule.LookupService{secrec.LookupService: ls}}, LS: ls, Members: members, config: c, host: host, journal: journal}
	if c.Listen != "" {
		var receiver termsroute.Receiver
		var gate *termsroute.Gate
		if len(priced) > 0 {
			ledger, err := termsroute.OpenLedger(c.StateDir, termsroute.LayoutSpread, now)
			if err != nil {
				return nil, err
			}
			out.ledger = ledger
			receiver = ledger
			gate = termsroute.GateFor("bsecret", host, hdrs, c.Accept, c.StateDir)
		}
		f, err := termsroute.New(termsroute.Options{App: "bsecret", Service: secrec.LookupService, Classes: Classes, PaymentProtocol: bwallet.PaymentProtocol,
			LS: RouteAnswerer{LS: ls}, Host: host, Prices: c.Prices, Payee: c.PayeeKey, Receiver: receiver, Headers: hdrs, Gate: gate,
			Sessions: c.Sessions, Budget: c.Budget, Responses: c.Response, Now: now})
		if err != nil {
			return nil, err
		}
		if out.ledger != nil {
			f.RestoreFast(out.ledger.Fast)
		}
		out.Front = &Front{Front: f, Addr: c.Listen}
	}
	terms, sessions, handshakes, responses, payments := "none", "none", "none", "none", "none"
	if c.Listen != "" {
		terms = c.Listen
		sessions = fmt.Sprintf("%d, idle %ds", c.Sessions.Max, int(c.Sessions.TTL/time.Second))
		handshakes = fmt.Sprintf("%g/s burst %d, per address %g/s burst %d", c.Budget.PerSec, c.Budget.Burst, c.Budget.PerAddressPerSec, c.Budget.AddressBurst)
		responses = fmt.Sprintf("%g/s burst %d a session", c.Response.PerSec, c.Response.Burst)
	}
	if out.Front != nil && out.Front.Gate != nil {
		if out.Front.Gate.Networked() {
			payments = fmt.Sprintf("fast to %d sat, payer %d, total %d", c.Accept.Policy.ThresholdSats, c.Accept.Policy.PayerLimit, c.Accept.Policy.TotalLimit)
		} else {
			payments = "held until mined (no arcade or asset URL)"
		}
	}
	pricedNames := make([]string, 0, len(priced))
	for n := range priced {
		pricedNames = append(pricedNames, n)
	}
	privateNames := make([]string, 0, len(c.Private))
	for n := range c.Private {
		privateNames = append(privateNames, n)
	}
	topicNames := make([]string, 0, len(topics))
	for t := range topics {
		topicNames = append(topicNames, t)
	}
	journalLine := "each line"
	if c.JournalSync > 0 {
		journalLine = fmt.Sprintf("every %s", c.JournalSync)
	}
	host.Log("bsecret module mounted", map[string]any{"topics": strings.Join(sortedStrings(topicNames), ","), "lookup": secrec.LookupService, "headers": c.HeadersURL,
		"terms": terms, "priced": orNone(sortedStrings(pricedNames)), "sessions": sessions, "handshakes": handshakes, "responses": responses,
		"private": orNone(sortedStrings(privateNames)), "payments": payments, "journal_sync": journalLine, "build": Build})
	return out, nil
}

func orNone(a []string) string {
	if len(a) == 0 {
		return "none"
	}
	return strings.Join(a, ",")
}

// journalSyncs counts the rows journal's timed fsyncs and logs the first
// failure of a run of them and the recovery after it.
func journalSyncs(host bmodule.Host) func(lines int, took time.Duration, err error) {
	var mu sync.Mutex
	failing := false
	return func(lines int, took time.Duration, err error) {
		m := host.Metrics()
		m.Inc("bsecret_journal_sync_seconds_total", nil, took.Seconds())
		result := "ok"
		if err != nil {
			result = "error"
		}
		m.Inc("bsecret_journal_syncs_total", map[string]string{"result": result}, 1)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case err != nil && !failing:
			failing = true
			host.Log("ls_bsecret could not sync the journal; its lines stay pending and the sync is tried again", map[string]any{"lines": lines, "err": err.Error()})
		case err == nil && failing:
			failing = false
			host.Log("ls_bsecret journal synced again", map[string]any{"lines": lines})
		}
	}
}

// Close flushes the rows journal and closes it (Start does when its context
// ends). A host that stops without it leaves at most the last sync window's
// lines in the page cache: written, not yet on disk.
func (m *Mounted) Close() error {
	if c, ok := m.journal.(interface{ Close() error }); ok {
		return c.Close()
	}
	return nil
}

// Start serves the terms route (when configured) until ctx ends, and runs
// the background tick: the payment watch every TickEvery and retention
// every PruneEvery once the index is restored. It returns when ctx ends,
// after closing the rows journal (Close).
func (m *Mounted) Start(ctx context.Context) error {
	defer func() { _ = m.Close() }()
	go func() {
		pruned := time.Now()
		t := time.NewTicker(TickEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if m.Front != nil {
				m.Front.Tick(ctx)
			}
			if !m.LS.Restored() || time.Since(pruned) < PruneEvery {
				continue
			}
			pruned = time.Now()
			m.LS.Prune(ctx)
		}
	}()
	if m.Front == nil {
		<-ctx.Done()
		return nil
	}
	return m.Front.Listen(ctx, m.Front.Addr)
}

// New is the factory a host calls: the configuration from getenv, checked
// against OVERLAY_TOPICS and OVERLAY_SYNC_PEERS.
func New(host bmodule.Host, getenv func(string) string) (*Mounted, error) {
	if getenv == nil {
		return nil, errors.New("bsecret: no environment")
	}
	var topics []string
	for _, t := range strings.Split(getenv("OVERLAY_TOPICS"), ",") {
		if t = strings.TrimSpace(t); t != "" {
			topics = append(topics, t)
		}
	}
	if err := CheckNoSync(getenv("OVERLAY_SYNC_PEERS")); err != nil {
		return nil, err
	}
	c, err := ParseConfig(getenv)
	if err != nil {
		return nil, err
	}
	return Mount(host, c, topics, nil, nil, nil)
}

func sortedStrings(a []string) []string {
	out := append([]string(nil), a...)
	sort.Strings(out)
	return out
}
