# Changelog

All notable changes. Versions follow [semantic versioning](https://semver.org);
until 1.0, a minor release may change the configuration.

## 0.14.1 - 2027-01-02

### Changed

- Pins bcommon v0.69.0 (was v0.59.0) and borg v0.17.0 (was v0.15.0), the
  latest releases of both.
- Dependency, toolchain and CI updates, and documentation brought current
  with the code.

## 0.14.0 - 2026-12-20

### Added

- Large secrets in bstore (ruling O31; roadmap "Next" item 1). A `content`
  source may be a bstore bucket, `bstore:<gateway URL>/<bucket>`. A writer
  puts a ciphertext over the inline bound there under the lowercase hex of
  its SHA-256, and a reader gets it back through the gateway and holds it to
  the record's hash and length, as it does for every source. Requests are
  signed by bcommon's new `bstoreclient` (AWS Signature Version 4) with the
  new keys `bstore_access_key`, `bstore_secret_file` (read when used, never
  printed; a regular file open to nobody else, `chmod 600`, or refused),
  `bstore_region` and `bstore_insecure` (plain `http` to a gateway that is
  not loopback is refused unless it is `true`). No redirect is followed.
  `doctor` reports the access key and warns on a secret file open to
  others and on plain `http`. Records are unchanged: the hash and length, no locator (docs/frozen.md).
  Directories and `http(s)` sources work as before.
- The TypeScript module's scenario tests, ported to the Go module
  (`module/scenario_test.go`) over a Go test minter
  (`internal/testmint`, the twin of `host/src/testmint.ts`): pages of 64
  tokens and 16 carriers, the bound of 8 tokens at one seq, retention's
  floors and the sticky dropped winner, and a reorganization's two
  branches.

### Changed

- `Store.Put` takes a context, and a writer stores into the first bucket or
  directory in `content`. With neither, `put` of a large secret says "no
  content target is configured" (was "no content directory").
- Pins bcommon v0.59.0 (was v0.56.1), the first release with
  `bstoreclient`.

### Fixed

- The module reports its own version when a host mounts it
  (`bsecret module mounted ... build=github.com/lightwebinc/bsecret vX.Y.Z`):
  `module.Build` is read from the host binary's build information. Before,
  it stayed `unversioned` unless the host set it, which overlay-engine did
  for its other modules and not for bsecret.

### Removed

- The borg version 1 client end to end (`cmd/bsecret/e2e_test.go`,
  `make e2e-client`). It drove `init -borg` and the TypeScript reference
  host, neither of which exists any more. The version 2 flow on the
  overlay-engine image is `scripts/quickstart-check.sh`, which CI runs on
  every change; the command's other steps (removal and re-keying, the paid
  audit and the payee, unicast with a host down, a second home) are the
  in-process flow tests in `cmd/bsecret`.

## 0.13.0 - 2026-12-19

### Changed

- Pins borg v0.15.0 (was v0.14.0), the latest borg release.
  The quickstart builds the borg command at this pin, and from v0.15.0 it
  keeps the root's custody key in every group it makes (hosts reported
  `custody-missing` for groups made by v0.14.0).
  `scripts/quickstart-check.sh` counts the custody key among the group's
  members.

### Removed

- `init -borg DIR`. It read `DIR/identity.json`, which a borg version 2
  home never has: its key is in its wallet. The way to make a home around
  that key is the wallet itself (`wallet = wire:<URL>`, then `bsecret
  init`), and every later command needs `wallet` set regardless, so the
  flag has no version 2 equivalent worth keeping. `init -borg` now exits 2
  with that advice; `init -from FILE` still takes an identity file carried
  by hand.

## 0.12.1 - 2026-12-19

### Changed

- The quickstart is version 2: a compose project with a stand-in chain
  (devchain, with its journal), two hosts on the `overlay-engine` image
  pinned by digest with the borg and bsecret modules, and one BRC-100
  wallet (bfinger's walletd) per person or machine, the organization's
  paid by `devchain fund`. QUICKSTART.md and `scripts/quickstart-check.sh`
  walk the same steps: an organization and a group (borg), a role that
  releases secrets, a vault and a secret, the secret served to a member
  and refused to a stranger, a machine enrolled and the vault re-keyed to
  the group's new epoch. The quickstart no longer needs borg's images or
  the TypeScript host image.
- bcommon v0.56.1 (the devchain's asset headers carry their fields, so
  borg's reader takes the devchain's best block) and devkit v0.3.0, in Go
  and in the host's vendored TypeScript library.

## 0.12.0 - 2026-12-19

### Changed

- Pins borg v0.14.0 and bcommon v0.54.0, the first tagged releases of borg
  version 2 (the borg pin was an untagged commit of its v2 branch).
- **Breaking, configuration:** a private crypt's membership is read with
  borg's version 2 reader, not asked of a borg host. The Go module reads
  each governor `[hall, origin]` the organization's vaults name from two or
  more `BSECRET_HALL_URL` hosts against its headers and its chain view
  (`BSECRET_ASSET_URL` or `BSECRET_CHAIN`, now required with
  `BSECRET_PRIVATE`); an asker is a member when a group of a governor holds
  its key. Version 2 borg hosts have no `member-of` class, so the old
  question was refused and every member was refused with it. The
  TypeScript host has no version 2 reader and now refuses to start with
  `BSECRET_PRIVATE`, naming the Go module.
- **Breaking, record format:** the vault record gains key 20, `origin`
  (bytes(36), required, fixed at the first token). With key 7 `hall` it names
  the vault's governor, the borg version 2 organization `[hall, origin]`
  whose group keys the vault. Keys 21 and above are now the unknown ones. A
  vault record without key 20 is refused `missing`. Every vector is
  regenerated.
- **Breaking:** bsecret reads groups through borg version 2 (`reader`,
  `hostclient`, `nodespend`). The vault's governor comes from the new
  `origin` configuration key; a vault is not created without one. Each
  device opens with its own wallet as a member of the group: the
  organization signer key and the `key` and `release` commands that used
  it are gone. A release asks borg's strict `enforce` for
  `bsecret/release/<name>` before any key opens, and keeps the signed
  receipt in state. A member added to a group begins a new epoch, so the
  vault re-keys before the new member reads.
- **Breaking:** a member asks the release by name before anything is
  opened. `list` and `serve` open only the names this home was released
  before, each `-name` (new on both), and for `serve` a name a request
  asks for; the rest are listed by identifier. A denied request is a
  403, and a denied name stays out of `serve`'s status. A member's
  `serve` refuses `stale` whatever `-refuse` says; `-serve-stale` turns
  that off.
- Release receipts are kept one per secret and governor tip, verified
  before they are kept. A kept receipt answers while the governor reads
  live, not pending, at its tip, so nothing is signed again.
- **Breaking, record format:** a vault record whose `origin` is all zero
  is refused `range` (Go and TypeScript codecs). No vector held one.

## 0.11.1 - 2026-12-17

### Fixed

- A payment left open that the wallet is asked to send is judged by the
  status the wallet gives it (bcommon `purse.Send`), not by the absence
  of an error. BSV Desktop answers a send it cannot make with the status
  `failed` and no error, and such a payment was taken for sent and its
  record closed. It now stays open unless the chain view knows the
  payment. The same reading applies to the send that follows a host's
  answer (bcommon `purse.External`).

## 0.11.0 - 2026-12-17

### Added

- A priced question from a home whose key is in a wallet of its own
  (`wallet = wire:<URL>`) is paid by that wallet (bcommon
  `purse.External`): the wallet picks the coins and keeps the change,
  bsecret bounds the payment and the fee, and has the wallet send it
  once the host has had it. Such a question was refused before. A
  payment a run that stopped left open in the wallet is recorded in the
  home (`openPayments`), with whether the host accepted it. The next
  priced question has the wallet send one the host accepted or the
  chain view knows, and lets go only one no host accepted that the
  chain does not know. A payment the wallet made that bsecret cannot
  use is let go in the same run.
- `wallet = wire:json+http://127.0.0.1:PORT` reaches a desktop wallet's
  JSON interface (BSV Desktop) as well as the wallet wire.

### Changed

- bcommon v0.52.0.

### Fixed

- An image built for arm64 carried amd64 binaries (the published
  image is amd64 only). The builder stage set defaults on `TARGETOS`
  and `TARGETARCH`, which replace the platform BuildKit passes. The
  arguments are now declared without a value, and the build fails if
  a binary's architecture is not its platform's.

## 0.10.0 - 2026-12-15

### Upgrading

- A home used from a container needs `BSECRET_HOST_ID` (a value that stays
  the same across restarts) before the upgrade, then one command with
  `-take-lease`: a container made again has a new host name and no machine
  identity, so the lease refuses it otherwise.

### Added

- A home is used from one host at a time. Besides the lock, which excludes
  other commands on the same host, the first command that takes a home
  writes a lease naming its host, and a command on another host is refused
  until it is run once with `-take-lease`. A container sets `host_id`
  (`-host-id`, `BSECRET_HOST_ID`), a value that stays the same across
  restarts: a container made again without one (a Kubernetes pod, for
  example) is refused the home it used before. A `host_id` read from a
  config file inside the home is refused: that file moves with the home.
  The quickstart compose file and the image smoke test name a host id.
- `enroll request` takes the home's lock, as every command that writes into
  the home does, and `init -from` takes it before it copies the identity in.

### Changed

- bcommon v0.51.0 (was v0.50.0), for its `homelock` package. Its
  `resolve.IsPublic` also counts more reserved IPv6 prefixes as not public.
- borg v0.12.2 (was v0.12.1): Go 1.27.5 and dependency updates
  (golang.org/x/net security fix), no change to what borg answers. The
  release gate refuses a borg pin below the one overlay-engine requires.

## 0.9.1 - 2026-12-09

### Changed

- bcommon v0.50.0 (was v0.44.0) and borg v0.12.1 (was v0.10.0). No change
  to what bsecret accepts, sends or stores; borg's golden vectors pass
  unchanged.
- Documentation: what each party learns.

## 0.9.0 - 2026-12-08

### Changed

- A header source may be a BRC-100 wallet: `wallet:URL` asks the wallet's HTTP
  interface for the headers the wallet itself follows, each held to its proof of
  work (bcommon v0.44.0, was v0.43.0).
- The module reads its header source by bcommon's `headers.ModuleSource`
  (bcommon v0.43.0, was v0.42.0): the rule is the one it had, `BSECRET_HEADERS_URL`,
  else the host's `OVERLAY_CHAIN_TRACKER_URL` when that is a native source.

## 0.8.0 - 2026-12-08

### Changed

- A refusal is bcommon's `module.Refused` (bcommon v0.42.0, was v0.40.0). overlay-engine
  answers a final one `400`, and catch-up does not ask for it again; `unmined` is
  "not yet", which an engine that reads deferrals answers `503` and asks for
  again. Before, every refusal was answered `500`.
- borg v0.10.0 (was v0.8.1).
- Documentation: the host pages lead with the Go module on overlay-engine,
  mounted when `OVERLAY_MODULES` names `bsecret`; the quickstart says which
  images are published and which are built locally.

## 0.7.3 - 2026-12-06

### Changed

- go-sdk v1.7.11 (was v1.7.8).

## 0.7.2 - 2026-11-25

### Changed

- The images are rebuilt on newer base images. No change to the command,
  the records or the host module.

## 0.7.1 - 2026-11-24

### Changed

- go-sdk v1.7.8 (was v1.7.5), bcommon v0.40.0 (was v0.37.0), bcommon's
  devkit v0.2.3, borg v0.8.1 (was v0.8.0).

## 0.7.0 - 2026-11-22

### Changed

- The TypeScript host module moves to `@bsv/sdk` 4.1.2 (was 2.7.1) and
  `@bsv/overlay` 2.8.0 (was 2.3.1).
- bcommon v0.37.0 (was v0.35.1) and borg v0.8.0 (was v0.7.7).

## 0.6.8 - 2026-11-22

### Changed

- No change to the command, the records or the host module: the TypeScript
  package's version follows the tag.

Older versions: [Releases](https://github.com/lightwebinc/bsecret/releases).
