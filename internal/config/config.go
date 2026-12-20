// Package config resolves the bsecret command's settings: flags, then
// BSECRET_* in the environment, then the config file, then the built-in
// default.
//
// The overlay addresses have no default: the overlay hosts of the crypt and
// of the hall, the facade, where large ciphertexts are kept, and the host a
// priced question goes to. A default there would quietly send an
// organization's records, or a member's questions, to somebody else's
// server, so a command that needs one and finds none is a usage error.
//
// The chain services do, on mainnet and testnet, so that a home needs no
// node of its own (Resolve): headers and the chain view from WhatsOnChain
// (woc:main, woc:test), checked against their proof of work and the
// headers, and GorillaPool's public arcade to broadcast (arcade:main,
// arcade:test). A regtest chain has no public services and no defaults.
package config

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lightwebinc/bcommon/feepolicy"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/publish"
	"github.com/lightwebinc/bcommon/wirewallet"

	"github.com/lightwebinc/borg/borgrec"

	"github.com/lightwebinc/bsecret/internal/limits"
	"github.com/lightwebinc/bsecret/internal/secrec"
)

// Config is the resolved settings.
type Config struct {
	// ArcadeKey is the bearer token for an arcade installation in Settle.
	ArcadeKey string
	// Asset is the node's asset API base URL. It is the older spelling of
	// Chain = asset:<URL>, and the node coinbase is mined through (regtest).
	Asset string
	// Chain is the chain view: where transactions, proofs and spends are
	// read (nodeapi.ParseChain): woc:main, woc:test, asset:<URL>, or a
	// list. Resolve defaults it to woc:<network> on main and test.
	Chain string
	// ChainTreeCount is how many outputs a new chain tree has.
	ChainTreeCount int
	// Content is where a ciphertext too large to be carried is kept: a
	// bstore bucket (bstore:<gateway URL>/<bucket>, which a writer stores
	// into and a reader reads from through the gateway), a directory (a
	// writer stores into it, a reader reads from it) or an http(s) base
	// URL a reader fetches <base>/<hash> from, comma separated when there
	// are several. A ciphertext is named by the lowercase hex of its
	// SHA-256.
	Content []string
	// BstoreAccessKey and BstoreSecretFile are the access key a bstore
	// gateway's operator configured and the file holding its secret;
	// BstoreRegion the region the gateway signs for (us-east-1 if empty).
	// The secret is read from the file when a bstore source is used and
	// is never kept in the configuration.
	BstoreAccessKey  string
	BstoreRegion     string
	BstoreSecretFile string
	// BstoreInsecure takes a bstore gateway over plain http on a host that
	// is not loopback (bstore_insecure = true); off, such a gateway is
	// refused.
	BstoreInsecure bool
	// Crypt is the crypt identifier <name>_<suffix> a command uses when it
	// names none.
	Crypt string
	// Delay is the propagation delay: how long after a mined object's block
	// is in the publisher's headers it is published (spec section 8.3).
	Delay time.Duration
	// Facade is the overlay host a publisher submits to in mode plane.
	Facade string
	// Fee is the miner fee policy (feepolicy.Config), from the fee_* keys.
	// Unset keys keep mint.DefaultFees.
	Fee feepolicy.Config
	// Freshness bounds how old a writer's evidence that the vault's and the
	// group's latest tokens are unspent may be when it publishes a version
	// (spec section 7.1). Every transition retakes the evidence as it is
	// built, whatever this says.
	Freshness time.Duration
	// FundUnmined is whether fund -beef takes a payment not yet mined
	// whose parents are proven: "accept" (the default) or "refuse".
	FundUnmined string
	// Hall is the borg hall a new vault's group lives in.
	Hall string
	// HallHosts are the overlay hosts asked about the group's hall; unset,
	// Hosts are asked.
	HallHosts []string
	// HeaderToken is the bearer token a header source is sent (a
	// block-headers-service requires one).
	HeaderToken string
	// HeaderURL is the header source every proof is checked against:
	// woc:main, woc:test, bhs:URL, arcade:URL, chaintracks:URL or a
	// bridge's /v1 base URL. Resolve defaults it to woc:<network> on main
	// and test.
	HeaderURL string
	// Home is the identity's directory: key, coin pool and state.
	Home string
	// HostID is this host's identity for the home's lease, for a host with
	// no lasting identity of its own (a container): a value that stays the
	// same across restarts. Empty uses what the system reports.
	HostID string
	// hostIDFile is the config file HostID was read from, when neither the
	// environment nor a flag set it (CheckHostID).
	hostIDFile string
	// Hosts are the overlay hosts of the crypt a reader asks. In mode
	// unicast they are every host a publisher submits to; in mode plane
	// mined objects also go to each of them directly.
	Hosts []string
	// LookupAuth asks every ls_bsecret question over BRC-104 as this home's
	// identity, at each host's base URL: what a private crypt's hosts
	// require (spec section 10.4).
	LookupAuth bool
	// MaxFetch is the most ciphertext a reader fetches by hash, in bytes.
	MaxFetch int
	// Mode is how a publisher's objects reach the hosts: "plane" or
	// "unicast".
	Mode string
	// Network is "main", "test" or "regtest".
	Network string
	// ObjectBound is the largest object the plane takes, in bytes.
	ObjectBound int
	// Org is the owner a reader's command reads when it names none: the
	// organization's identity key, 66 lowercase hex digits.
	Org string
	// Origin is the governor of a new vault: the origin of the borg
	// organization, in hall Hall, whose group keys it (72 lowercase hex
	// digits; borg prints it). A vault records it (docs/spec.md section 3,
	// key 20).
	Origin string
	// Originator is the BRC-100 originator presented to the wallet.
	Originator string
	// PaidHost is the base URL of ls_bsecret on the host a priced question
	// is asked of: the host's terms route (spec section 10.3).
	PaidHost string
	// Quorum is, in mode unicast, how many of Hosts must take a carrier for
	// it to count as published: "all", "majority", "one" or a number.
	// Tokens and sweeps always need every host.
	Quorum string
	// RPC is the node's JSON-RPC URL; RPCUser and RPCPass its basic auth.
	RPC     string
	RPCPass string
	RPCUser string
	// Settle is the settlement leg transactions are broadcast through
	// (publish.ParseSettler): arcade:main, arcade:test, arcade:<url>,
	// arc:<url>, rpc:<url> or tcp:<host:port>. Resolve defaults it to
	// arcade:<network> on main and test.
	Settle string
	// Timeout bounds each request to a host, node or header source.
	Timeout time.Duration
	// TreeCount is how many outputs a new secret funding tree has.
	TreeCount int
	// Vault is the vault a command uses when it names none: its
	// identifier, 64 lowercase hex digits, or its display name.
	Vault string
	// Wallet is where the home's identity key is held: "embedded" (the
	// default, identity.json in the home) or wire:<URL>, a BRC-100 wallet
	// at a loopback URL: http for the wallet wire, json+http for a desktop
	// wallet's JSON interface.
	Wallet string
	// WoCKey is a WhatsOnChain API key, and WoCRate the requests a second
	// its plan allows (zero is the free rate, 3).
	WoCKey  string
	WoCRate float64
}

// WalletEmbedded is the wallet key's default: the home's own identity file.
const WalletEmbedded = "embedded"

// The modes and the named quorums.
const (
	ModePlane      = "plane"
	ModeUnicast    = "unicast"
	QuorumAll      = "all"
	QuorumMajority = "majority"
	QuorumOne      = "one"
)

// Need is how many of n hosts the quorum q requires. A number above n is an
// error: a quorum no host set can meet would refuse every publish.
func Need(q string, n int) (int, error) {
	if n < 1 {
		return 0, errors.New("no hosts")
	}
	switch q {
	case QuorumAll, "":
		return n, nil
	case QuorumMajority:
		return n/2 + 1, nil
	case QuorumOne:
		return 1, nil
	}
	k, err := strconv.Atoi(q)
	if err != nil || k < 1 {
		return 0, fmt.Errorf("quorum %q is not all, majority, one or a positive number", q)
	}
	if k > n {
		return 0, fmt.Errorf("quorum %d is more than the %d configured host(s)", k, n)
	}
	return k, nil
}

// DefaultHome is ~/.bsecret, or .bsecret when there is no home directory.
func DefaultHome() string {
	if h, err := os.UserHomeDir(); err == nil {
		return filepath.Join(h, ".bsecret")
	}
	return ".bsecret"
}

// Defaults are the built-in values for the keys that have one.
func Defaults() Config {
	return Config{
		ChainTreeCount: limits.DefaultChainTreeCount,
		Delay:          limits.DefaultDelay,
		Freshness:      limits.DefaultFreshness,
		FundUnmined:    "accept",
		Home:           DefaultHome(),
		MaxFetch:       limits.DefaultMaxFetch,
		Mode:           ModePlane,
		Network:        "main",
		ObjectBound:    limits.DefaultObjectBound,
		Originator:     "bsecret",
		Quorum:         QuorumAll,
		RPCPass:        "bitcoin",
		RPCUser:        "bitcoin",
		Timeout:        limits.DefaultTimeout,
		TreeCount:      limits.DefaultTreeCount,
	}
}

// Keys is the file grammar's key list, in lexicographic order. A key not in
// it is an error: a misspelt key that was silently ignored would leave a
// setting at its default with no sign that the file was ever read.
var Keys = []string{"arcade_key", "asset", "bstore_access_key", "bstore_insecure", "bstore_region", "bstore_secret_file", "chain", "chain_tree_count", "content", "crypt", "delay", "facade", "fee_dust",
	"fee_floor", "fee_max_rate", "fee_max_tx", "fee_min_rate", "fee_policy_urls", "fee_rate", "fee_source", "freshness",
	"fund_unmined", "hall", "hall_hosts", "header_token", "header_url", "home", "host_id", "hosts", "lookup_auth", "max_fetch", "mode", "network",
	"object_bound", "org", "origin", "originator", "paid_host", "quorum", "rpc", "rpc_pass", "rpc_user", "settle", "timeout",
	"tree_count", "vault", "wallet", "woc_key", "woc_rate"}

// ErrUnknownKey reports a key the grammar does not define.
var ErrUnknownKey = errors.New("config: unknown key")

// Path is the config file location: the -config flag, else
// $BSECRET_HOME/config, else $XDG_CONFIG_HOME/bsecret/config, else
// ~/.bsecret/config.
func Path(flagPath string, getenv func(string) string) string {
	if flagPath != "" {
		return flagPath
	}
	if h := getenv("BSECRET_HOME"); h != "" {
		return filepath.Join(h, "config")
	}
	if x := getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "bsecret", "config")
	}
	return filepath.Join(DefaultHome(), "config")
}

// Parse reads the key = value grammar: one setting per line, '#' comments,
// blank lines ignored, a key at most once.
func Parse(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	line := 0
	for sc.Scan() {
		line++
		t := strings.TrimSpace(sc.Text())
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			return nil, fmt.Errorf("config line %d: not key = value", line)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !known(k) {
			return nil, fmt.Errorf("%w: line %d: %q", ErrUnknownKey, line, k)
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("config line %d: %q set twice", line, k)
		}
		out[k] = v
	}
	return out, sc.Err()
}

func known(k string) bool {
	for _, x := range Keys {
		if x == k {
			return true
		}
	}
	return false
}

// Load resolves the file (a missing one is fine) and the environment over
// the defaults. Flags are applied by the caller afterwards with Apply.
func Load(path string, getenv func(string) string) (Config, error) {
	c := Defaults()
	vals := map[string]string{}
	if f, err := os.Open(path); err == nil { //nolint:gosec // the operator's own path
		defer func() { _ = f.Close() }()
		vals, err = Parse(f)
		if err != nil {
			return c, fmt.Errorf("%s: %w", path, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return c, err
	}
	fileHostID := vals["host_id"] != ""
	for _, k := range Keys {
		if v := getenv("BSECRET_" + strings.ToUpper(k)); v != "" {
			vals[k] = v
		}
	}
	c, err := c.Apply(vals)
	if err == nil && fileHostID && getenv("BSECRET_HOST_ID") == "" {
		c.hostIDFile = path
	}
	return c, err
}

// CheckHostID refuses a host_id read from a config file inside the home.
// That file moves with the home to whichever host picks it up, so every
// such host would name itself the same and the home's lease would refuse
// none of them. Call it once the home is resolved.
func (c Config) CheckHostID() error {
	if c.hostIDFile == "" {
		return nil
	}
	home, err1 := filepath.Abs(c.Home)
	dir, err2 := filepath.Abs(filepath.Dir(c.hostIDFile))
	if err1 != nil || err2 != nil {
		return nil
	}
	if r, err := filepath.EvalSymlinks(home); err == nil {
		home = r
	}
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		dir = r
	}
	rel, err := filepath.Rel(home, dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil
	}
	return fmt.Errorf("config: host_id is set in %s, inside the home %s. That file moves with the home, so every host that picks the home up would name itself the same and the home's lease would refuse none of them. Set it in the environment (BSECRET_HOST_ID), with -host-id, or in a config file kept outside the home (-config), and remove it from this file", c.hostIDFile, c.Home)
}

// IsKeyHex reports whether s is an identity key that may own a vault or be
// a member: 66 lowercase hex digits whose bytes meet the key rule.
func IsKeyHex(s string) bool {
	if len(s) != 66 || strings.ToLower(s) != s {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && secrec.CheckIdentity(b) == nil
}

// IsHex32 reports whether s is 64 lowercase hex digits: a vault or secret
// identifier, or a txid.
func IsHex32(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func positiveInt(k, v string, lo, hi int, why string) (int, error) {
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("config: %s %q is not a number from %d to %d: %s (docs/limits.md)", k, v, lo, hi, why)
	}
	return n, nil
}

// BstorePrefix marks a content source that is a bstore bucket.
const BstorePrefix = "bstore:"

// ParseBstore reads a bstore content source, bstore:<gateway URL>/<bucket>,
// into the gateway's base URL and the bucket's S3 name. The bucket may be
// written as its identifier (with "_") or its S3 name (with "-").
func ParseBstore(src string) (endpoint, bucket string, err error) {
	raw := strings.TrimPrefix(src, BstorePrefix)
	u, perr := url.Parse(raw)
	if perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", fmt.Errorf("%q is not bstore:<gateway URL>/<bucket>, the gateway http or https", src)
	}
	b := strings.Trim(u.Path, "/")
	if b == "" || strings.Contains(b, "/") {
		return "", "", fmt.Errorf("%q names no bucket, or more than one path segment: bstore:<gateway URL>/<bucket>", src)
	}
	alnum := func(c byte) bool { return 'a' <= c && c <= 'z' || '0' <= c && c <= '9' }
	for _, r := range b {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789-_.", r) {
			return "", "", fmt.Errorf("%q: the bucket %q is not a bucket name", src, b)
		}
	}
	if !alnum(b[0]) || !alnum(b[len(b)-1]) {
		return "", "", fmt.Errorf("%q: the bucket %q does not begin and end with a letter or a digit", src, b)
	}
	return u.Scheme + "://" + u.Host, strings.ReplaceAll(b, "_", "-"), nil
}

func list(v string) []string {
	var out []string
	for _, h := range strings.Split(v, ",") {
		if h = strings.TrimSpace(h); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// Apply sets the given keys the same way for a file, the environment or
// flags, so all three parse alike.
func (c Config) Apply(vals map[string]string) (Config, error) {
	for _, k := range Keys {
		v, ok := vals[k]
		if !ok {
			continue
		}
		var err error
		switch k {
		case "arcade_key":
			c.ArcadeKey = v
		case "asset":
			c.Asset = v
		case "chain":
			c.Chain = v
		case "chain_tree_count":
			c.ChainTreeCount, err = positiveInt(k, v, 1, limits.MaxChainTreeCount, "a vault's first token carries its chain tree whole")
		case "bstore_access_key":
			c.BstoreAccessKey = v
		case "bstore_insecure":
			if v != "true" && v != "false" {
				return c, fmt.Errorf("config: bstore_insecure must be true or false, got %q", v)
			}
			c.BstoreInsecure = v == "true"
		case "bstore_region":
			c.BstoreRegion = v
		case "bstore_secret_file":
			c.BstoreSecretFile = v
		case "content":
			c.Content = list(v)
			for _, src := range c.Content {
				if strings.HasPrefix(src, BstorePrefix) {
					if _, _, err := ParseBstore(src); err != nil {
						return c, fmt.Errorf("config: content: %w", err)
					}
				}
			}
		case "crypt":
			if v != "" && secrec.CheckCrypt(v) != nil {
				return c, fmt.Errorf("config: crypt %q is not a crypt identifier <name>_<suffix> (bsecret crypt new prints one)", v)
			}
			c.Crypt = v
		case "delay":
			d, perr := time.ParseDuration(v)
			if perr != nil || d < 0 || d > limits.MaxDelay {
				return c, fmt.Errorf("config: delay %q is not a duration from 0s to %s (docs/limits.md)", v, limits.MaxDelay)
			}
			c.Delay = d
		case "facade":
			c.Facade = v
		case "fee_dust", "fee_floor", "fee_max_tx":
			n, perr := strconv.ParseUint(v, 10, 64)
			if perr != nil {
				return c, fmt.Errorf("config: %s %q is not a whole number of satoshis", k, v)
			}
			switch k {
			case "fee_dust":
				c.Fee.Dust = &n
			case "fee_floor":
				c.Fee.Floor = &n
			default:
				c.Fee.MaxTx = n
			}
		case "fee_max_rate", "fee_min_rate", "fee_rate":
			rate, perr := mint.ParseRate(v)
			if perr != nil || rate.Sats == 0 {
				return c, fmt.Errorf("config: %s %q is not a rate SATS/BYTES such as 100/1000 (satoshis per bytes)", k, v)
			}
			switch k {
			case "fee_max_rate":
				c.Fee.MaxRate = &rate
			case "fee_min_rate":
				c.Fee.MinRate = &rate
			default:
				c.Fee.Rate = &rate
			}
		case "fee_policy_urls":
			c.Fee.PolicyURLs = list(v)
		case "fee_source":
			if v != feepolicy.SourceStatic && v != feepolicy.SourceARC {
				return c, fmt.Errorf("config: fee_source must be static or arc, got %q", v)
			}
			c.Fee.Source = v
		case "freshness":
			d, perr := time.ParseDuration(v)
			if perr != nil || d <= 0 || d > limits.MaxFreshness {
				return c, fmt.Errorf("config: freshness %q is not a duration above 0s and at most %s (spec section 7.1)", v, limits.MaxFreshness)
			}
			c.Freshness = d
		case "fund_unmined":
			if v != "accept" && v != "refuse" {
				return c, fmt.Errorf("config: fund_unmined must be accept or refuse, got %q", v)
			}
			c.FundUnmined = v
		case "hall":
			if v != "" && borgrec.CheckHall(v) != nil {
				return c, fmt.Errorf("config: hall %q is not a hall identifier <name>_<suffix> (borg hall new prints one)", v)
			}
			c.Hall = v
		case "hall_hosts":
			c.HallHosts = list(v)
			if len(c.HallHosts) > limits.MaxHosts {
				return c, fmt.Errorf("config: hall_hosts names %d hosts, over the limit of %d (docs/limits.md)", len(c.HallHosts), limits.MaxHosts)
			}
		case "header_token":
			c.HeaderToken = v
		case "header_url":
			c.HeaderURL = v
		case "home":
			c.Home = v
		case "host_id":
			c.HostID, c.hostIDFile = v, ""
		case "hosts":
			c.Hosts = list(v)
			if len(c.Hosts) > limits.MaxHosts {
				return c, fmt.Errorf("config: hosts names %d hosts, over the limit of %d: a reader asks every host, and a unicast publisher uploads every object to each (docs/limits.md)", len(c.Hosts), limits.MaxHosts)
			}
		case "lookup_auth":
			if v != "on" && v != "off" {
				return c, fmt.Errorf("config: lookup_auth must be on or off, got %q", v)
			}
			c.LookupAuth = v == "on"
		case "max_fetch":
			c.MaxFetch, err = positiveInt(k, v, 1, limits.MaxFetch, "the record bound on a ciphertext")
		case "mode":
			if v != ModePlane && v != ModeUnicast {
				return c, fmt.Errorf("config: mode must be plane or unicast, got %q", v)
			}
			c.Mode = v
		case "network":
			if v != "main" && v != "test" && v != "regtest" {
				return c, fmt.Errorf("config: network must be main, test or regtest, got %q", v)
			}
			c.Network = v
		case "object_bound":
			c.ObjectBound, err = positiveInt(k, v, 1, limits.MaxObjectBound, "no plane admits a larger object (BRC-149)")
		case "org":
			if v != "" && !IsKeyHex(v) {
				return c, fmt.Errorf("config: org %q is not an identity key (66 lowercase hex digits)", v)
			}
			c.Org = v
		case "origin":
			if v != "" && !IsOriginHex(v) {
				return c, fmt.Errorf("config: origin %q is not a governor origin (72 lowercase hex digits, the outpoint the organization's chain began at)", v)
			}
			c.Origin = v
		case "originator":
			c.Originator = v
		case "paid_host":
			c.PaidHost = v
		case "quorum":
			if _, qerr := Need(v, 1<<30); qerr != nil {
				return c, fmt.Errorf("config: %w", qerr)
			}
			c.Quorum = v
		case "rpc":
			c.RPC = v
		case "rpc_pass":
			c.RPCPass = v
		case "rpc_user":
			c.RPCUser = v
		case "settle":
			c.Settle = v
		case "timeout":
			d, perr := time.ParseDuration(v)
			if perr != nil || d <= 0 {
				return c, fmt.Errorf("config: timeout %q is not a positive duration", v)
			}
			if d < limits.MinTimeout || d > limits.MaxTimeout {
				return c, fmt.Errorf("config: timeout %s is outside the limits of %s to %s (docs/limits.md)", d, limits.MinTimeout, limits.MaxTimeout)
			}
			c.Timeout = d
		case "tree_count":
			c.TreeCount, err = positiveInt(k, v, 1, limits.MaxTreeCount, "every carrier's BEEF carries its whole funding tree")
		case "vault":
			c.Vault = v
		case "wallet":
			if v != "" && v != WalletEmbedded {
				url, ok := strings.CutPrefix(v, "wire:")
				if !ok {
					return c, fmt.Errorf("config: wallet must be embedded or wire:<URL>, got %q", v)
				}
				// json+http is a desktop wallet's JSON interface (BSV
				// Desktop); plain http is the wallet wire. Loopback either way.
				if werr := wirewallet.CheckURL(strings.TrimPrefix(url, "json+")); werr != nil {
					return c, fmt.Errorf("config: wallet %q: %w", v, werr)
				}
			}
			c.Wallet = v
		case "woc_key":
			c.WoCKey = v
		case "woc_rate":
			rate, perr := strconv.ParseFloat(v, 64)
			if perr != nil || rate <= 0 || rate > 1000 {
				return c, fmt.Errorf("config: woc_rate %q is not a number of requests a second above 0 and at most 1000", v)
			}
			c.WoCRate = rate
		}
		if err != nil {
			return c, err
		}
	}
	for k := range vals {
		if !known(k) {
			return c, fmt.Errorf("%w: %q", ErrUnknownKey, k)
		}
	}
	return c, nil
}

// IsOriginHex reports a governor origin: 72 lowercase hex digits.
func IsOriginHex(s string) bool {
	if len(s) != 2*secrec.OriginLen {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && hex.EncodeToString(b) == s
}

// GroupHosts are the hosts asked about the group's hall.
func (c Config) GroupHosts() []string {
	if len(c.HallHosts) > 0 {
		return c.HallHosts
	}
	return c.Hosts
}

// Resolve fills what a network has a default for and is not configured:
// on main and test, the chain view woc:<network>, the header source
// woc:<network> and the settlement leg arcade:<network>. The older key
// asset becomes the chain view asset:<URL>; asset and chain both set is
// refused, since which one is meant cannot be told. A regtest chain has no
// public services, so nothing is filled for it.
func (c Config) Resolve() (Config, error) {
	if c.Asset != "" {
		if c.Chain != "" {
			return c, fmt.Errorf("config: chain and asset are both set; asset is the older spelling of chain = asset:%s, so keep one", c.Asset)
		}
		c.Chain = "asset:" + c.Asset
	}
	if c.Network != "main" && c.Network != "test" {
		return c, nil
	}
	if c.Chain == "" {
		c.Chain = "woc:" + c.Network
	}
	if c.HeaderURL == "" {
		c.HeaderURL = "woc:" + c.Network
	}
	if c.Settle == "" {
		s, err := publish.DefaultSettle(c.Network)
		if err != nil {
			return c, err
		}
		c.Settle = s
	}
	return c, nil
}

// AssetURL is the node's asset API base URL: asset, else the first
// asset:<URL> backend the chain view names, else "".
func (c Config) AssetURL() string {
	if c.Asset != "" {
		return c.Asset
	}
	for _, item := range strings.Split(c.Chain, ",") {
		item = strings.TrimSpace(item)
		if m, rest, ok := strings.Cut(item, "="); ok && !strings.Contains(m, ":") {
			item = rest
		}
		if u, ok := strings.CutPrefix(item, "asset:"); ok && u != "" {
			return u
		}
	}
	return ""
}

// CheckNetwork refuses a WhatsOnChain chain view or a public arcade named
// for another network than the configured one.
func (c Config) CheckNetwork() error {
	for _, item := range strings.Split(c.Chain, ",") {
		item = strings.TrimSpace(item)
		if m, rest, ok := strings.Cut(item, "="); ok && !strings.Contains(m, ":") {
			item = rest
		}
		if n, ok := strings.CutPrefix(item, "woc:"); ok && n != c.Network {
			return fmt.Errorf("config: chain %s is the %s network but network is %s", item, n, c.Network)
		}
	}
	if n, ok := strings.CutPrefix(strings.TrimSpace(c.Settle), "arcade:"); ok && (n == "main" || n == "test") && n != c.Network {
		return fmt.Errorf("config: settle %s is the %s network but network is %s", c.Settle, n, c.Network)
	}
	return nil
}
