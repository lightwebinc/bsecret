# bsecret

[![CI](https://github.com/lightwebinc/bsecret/actions/workflows/ci.yml/badge.svg)](https://github.com/lightwebinc/bsecret/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/lightwebinc/bsecret)](https://github.com/lightwebinc/bsecret/releases)
[![Go version](https://img.shields.io/github/go-mod/go-version/lightwebinc/bsecret)](go.mod)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

> [!WARNING]
> **Experimental software.** bsecret is part of [bstack](https://github.com/lightwebinc/bstack),
> the applications and patterns built on [BSV Layered Multicast](https://github.com/lightwebinc/bsv-multicast).
> It is published to be built on and improved. Interfaces, formats and behavior may change
> rapidly between releases; pin an exact version.

Secrets management on Bitcoin, replicated by overlay hosts that hold
ciphertext and never a key. A secret is encrypted once under a random key;
the key is wrapped to the members of a group's current epoch; and when the
group removes a member, the vault must re-key everything it holds before it
does anything else.

> **The host.** The overlay host we run is [overlay-engine](https://github.com/lightwebinc/overlay-engine), the Go overlay host: it mounts this repository's Go module, `module/`, written to bcommon's `module` contract, when `OVERLAY_MODULES` names `bsecret` ([docs/host.md](docs/host.md#the-go-module)). The TypeScript host module under `host/` and the `bsecret-host` image, which runs it on the TypeScript reference host, are frozen: bug fixes only, and new behavior goes to the Go module.

## How it works

- **A secret is a keyed object.** Each version is encrypted under its own
  random content key, committed to before anyone holds it (BRC-369). The
  ciphertext is public; the key is wrapped to the owner's wallet and under
  the key of one epoch of a borg group.
- **Readers are a group's members.** Adding a reader is adding a member.
  Removing one begins a new epoch whose key the removed member never
  receives.
- **Revoke forces rotation, checked by every host.** A vault is a chain of
  mined tokens. Once it acknowledges a new epoch, no host admits anything
  onto that chain but the re-keying or retirement of what it held, until
  nothing is left under an earlier epoch. Hosts cannot make an owner
  acknowledge: readers and auditors see a vault that has not.
- **The chain is the audit trail.** Anyone with block headers verifies which
  versions the owner listed, in what order, under which epoch, and how long
  each stayed listed under an epoch a removed member held. No cooperation
  from a host or the owner is needed. The trail proves what the owner
  signed; that a version's key is wrapped under the epoch it names is
  checked by the members who open it.
- **Hosts are replicas, not authorities.** A host can withhold; it cannot
  forge, alter or decrypt.
- **Pseudonymous, not hidden.** Values, names and claims are inside the
  ciphertext. The organization's key, the vault's and secrets' identifiers,
  the display name, labels, sizes and timing are public: on chain, and at
  the hosts unless a host makes the crypt private, answering only its
  organizations and their groups' members
  ([who sees what](docs/user-guide.md#who-sees-what)).
- **Honest about what removal does.** A removed member keeps everything it
  could read. Removal protects what is written after the vault re-keys.

## Install

```console
$ go install github.com/lightwebinc/bsecret/cmd/bsecret@latest
$ go install github.com/lightwebinc/borg/cmd/borg@latest   # the owner also runs borg
```

Or download a static binary for Linux or macOS (amd64, arm64) from
[Releases](https://github.com/lightwebinc/bsecret/releases), or build the
image `ghcr.io/lightwebinc/bsecret` (`make docker-build`).

## Example: a vault on mainnet

The governor is a borg organization (`[hall, origin]`) with a group whose
members include the owner's key, and a role holding `bsecret/release/*`
bound to that group (`borg role define`, `borg bind`;
[borg](https://github.com/lightwebinc/borg)). A release asks the governor
for `bsecret/release/<name>`. The organization's root key is in a BRC-100
wallet; a member's or a machine's key may be the home's own. No node
is needed: by default bsecret reads from WhatsOnChain and broadcasts
through GorillaPool's public arcade, checking every proof against the
headers; use your own node where you have one. Nothing is mined for you:
fund the bsecret home with a payment from your own wallet.

```console
$ mkdir -p ~/.bsecret && cat > ~/.bsecret/config <<'CONF'
network    = main
mode       = unicast
wallet     = wire:json+http://127.0.0.1:3321
hosts      = https://host-a.example.com,https://host-b.example.com
hall       = example_<suffix>
origin     = <the organization's origin>
CONF
$ bsecret init                                  # a home around the wallet's identity key
identity     02c6…9a1e
fund address 1EUY…zipY (main)
$ # send about 20,000 sat from your own wallet to the fund address (a vault and ninety versions cost under 10,000)
$ bsecret fund -txid <txid of that payment>     # once mined; or fund -beef FILE at once
$ bsecret crypt new example                     # give the printed BSECRET_CRYPTS line to your hosts
$ bsecret vault create engineering -name ops    # a vault on a borg group
$ bsecret put db/password < new-password.txt    # a version, listed in a mined token
$ bsecret get db/password | psql ...            # a member reads, every check in order
$ borg org remove <key> -group engineering      # the removal is borg's: a new epoch
$ bsecret rotate -set db/password=new.txt -same-all   # acknowledge, re-key, sweep
$ bsecret -org <key> -vault <id> audit -free    # anyone: the trail, from headers
```

The owner's bsecret home shares nothing with its borg home but the
wallet: the organization's chain, its groups and their epoch keys are read
from the hall's hosts by borg's own reader. Members and auditors need no
coin. The full walk on mainnet or testnet is
[docs/examples.md](docs/examples.md); a sandbox on one machine that needs
no coin is [QUICKSTART.md](QUICKSTART.md).

## Documentation

| If you want to | Read |
| --- | --- |
| Run it on mainnet or testnet, step by step | [docs/examples.md](docs/examples.md) |
| Try it on one machine with no coin (a private regtest chain) | [QUICKSTART.md](QUICKSTART.md) |
| Understand the ideas and use it day to day | [docs/user-guide.md](docs/user-guide.md) |
| Set every key, flag and environment variable | [docs/configuration.md](docs/configuration.md) |
| Look up a command or an exit code | [docs/usage.md](docs/usage.md) |
| Serve secrets to a sidecar, Vault Agent or the External Secrets Operator | [docs/usage.md](docs/usage.md#serving), [docs/examples.md](docs/examples.md) |
| See how the pieces fit | [docs/architecture.md](docs/architecture.md) |
| Run an overlay host that carries a crypt | [docs/host.md](docs/host.md) |
| Know the defaults and caps, what was measured, and what things cost | [docs/limits.md](docs/limits.md) |
| Implement a compatible owner, reader, auditor or host | [docs/spec.md](docs/spec.md) (the specification) |
| Know what cannot change once published | [docs/frozen.md](docs/frozen.md) |
| Know what comes next | [docs/roadmap.md](docs/roadmap.md) |
| See what changed, release by release | [CHANGELOG.md](CHANGELOG.md) |

## Build and test

```console
$ (cd host && npm ci)   # once: the TypeScript package's dependencies
$ make verify           # gofmt, vet, dependency set, licenses, typecheck, vectors, tests
$ make bsecret          # the command, bin/bsecret
$ make module           # the frozen TypeScript host module, host/bundle/bsecret-module.js
$ make vectors          # regenerate the golden vectors, both languages
$ make e2e REFERENCE_HOST=/path/to/host   # the module on a local reference overlay host
$ make e2e-client REFERENCE_HOST=/path/to/host BORG_MODULE=/path/to/borg-module.js
                        # the command and borg's, against two local hosts loading both modules
$ make docker-build     # the command's and the local chain's images
$ make quickstart-check # QUICKSTART.md, run as written
```

Go 1.27.2 or later, and Node 24 for the TypeScript package under `host/`
(`make verify NODE=/path/to/node24` when it is not on `PATH`). The direct Go
dependencies are go-sdk v1.7.11, bcommon v0.56.1 and borg v0.14.0 (exact tags
in `go.mod`, asserted by `make verify`), and nothing else but bcommon's devkit, which
only the tests and the devchain and vectors commands import.

The record layer exists twice, held to one set of vectors: `internal/secrec`
in Go, and `host/` in TypeScript. Each reads what the other writes
(`testdata/vectors`, `testdata/ts`). `host/` is also the frozen TypeScript
host module: the topic manager `tm_bsecret_<crypt>` and the lookup service
`ls_bsecret`, bundled into one file a TypeScript overlay host loads by
path. The host to run is overlay-engine with the Go module, `module/`.

## Security

Report a vulnerability privately: [SECURITY.md](SECURITY.md).

## License

Apache 2.0; see [LICENSE](LICENSE), [NOTICE](NOTICE) and
[LICENSE-THIRD-PARTY](LICENSE-THIRD-PARTY).
