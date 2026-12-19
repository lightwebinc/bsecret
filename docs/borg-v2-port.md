# Moving bsecret to borg version 2

> **Done.** bsecret reads borg version 2 since v0.12.0 (borg v0.14.0).
> This note is kept as the record of the move; what is still open is in
> section 5.

bsecret read borg version 1 (borg v0.12.x): a group was its own chain of
group tokens, owned by an organization identity key. Borg version 2 names
an organization `[hall, origin]`, keeps its groups as records in the
organization's chain, and has no organization identity key. This note
maps every use bsecret made of borg version 1 onto version 2, and listed
what version 2 did not yet give and what needed a ruling before the code
moved.

## 1. Mapping

| bsecret before (v1) | Where | Version 2 | State |
| --- | --- | --- | --- |
| `reader.Client` (hosts, floor, source) | cmd, engine, vread | `reader.Reader` plus `hostclient.Hosts` (two hosts or more) and `nodespend.Source`/`Spenders` | equivalent |
| `rd.Group(hall, org, gid)` and `GroupView` (canonical group chain, `Begins`, `Members`, `EpochsOf`) | vread/group.go | `Reader.Read(hall, origin)` then `Org.Group(id)` (`borgrec.GroupState`), `Org.GroupsOf(key)` | equivalent, by organization not by key |
| `RollbackError` and the floor's `Forget` on a reorganization | vread/group.go | `reader.Memory` (`Held`, `Hold`, `Seen`); a walk that drops a held root step is refused as a rollback | equivalent; the reorganization path is the reader's |
| `rd.Open(w, me, view, epoch)` with labels `entry`/`token` and `Refused` | vread `OpenEpoch` | `Org.Open(w, me, id, epoch)` / `OpenCurrent`, errors `ErrNoEpoch`, `ErrNoWrap` | equivalent; no per-host refusal list (the reader verifies, hosts are not named) |
| `rd.Wraps(view, epoch)` and `WrapsMissing` | vread | `Org.Wraps(id, epoch)`, `Org.Missing(id)` | equivalent |
| `reader.Latest` (writer's freshness of the group's latest token) | vread `GroupFresh` | the walk's freshness rules (spend answer "as of" a block within 3 of the tip) | equivalent, inside `Read` |
| `ErrOverfull`, `ErrTruncated`, `Refusal` | vread, cmd | `hostclient` caps (`MaxAnswer`, `MaxOutputs`, `MaxChain`) and `ErrAnswer` | different: an over-bound answer is an error for that host, not a partial read |
| `reader.QuietSpend`, `reader.Spends` | engine, cmd/home | `nodespend.Source`, `nodespend.Spenders` (only a verifiable "spent" counts) | equivalent |
| `reader.GroupHex`, `ParseGroup`, `SubjectID`, `JoinSeqs`, `PubKey`, `Query`, `ErrHost`, `ErrNoChain` | cmd, engine | hex of `[16]byte` group id; `hostclient` errors; `reader.Read` errors | small renames |
| `borgrec.EpochID(record)` | vread | `borgrec.EpochID(hall, origin, group, epoch, commitment)` | equivalent; the id's bytes change |
| `borgrec.SymmetricKey(key)` | vread | `borgrec.SymmetricKey(Opened.Key)`, unchanged | equivalent |
| `borgrec.SignerPrivate`, `SignerKey`, `SignerWallet`, `ReleaserWallet` (the organization's signer key, a member of each group) | vread, cmd | none: version 2 has devices as signers and members (principal, R15); each device opens with its own wallet | **gap: replaced by design** |
| `borgrec.CheckHall` | config, cmd/vault | `borgrec` hall rules (v2 names) | equivalent |
| `borgrec.StatusCommitmentReuse`, `StatusRejoinUnrotated` | cmd/target | v2 group statuses (`group-mismatch`, epoch cap) | to map |
| Test host: `internal/testhost/borg.go` builds v1 group chains (`CreateGroup`, `Rotate`, `Wrap`, `Remove`) with `borgrec.TxGroupToken`, `TxWrap` | testhost | borg's `internal/readertest` and `internal/vectors2` | **gap: borg's builders are `internal`, bsecret cannot import them** |
| Golden vectors (`internal/vectors`): `CheckEpochToken`, `FoldGroup`, `DecodeWrap`, `Unwrap`, `Link` | vectors | v2 group and wrap records | to regenerate |

## 2. What changes in bsecret's own records

A vault and a secret name their owner by a 33-byte key (`org`, key 2) and
their group by a 16-byte id (key 8). Under version 2 a group belongs to an
organization named `[hall, origin]` (R18), not to a key. So the records
must name the group's organization. That is a change to bsecret's frozen
records (`docs/frozen.md` rows on `org` and `group`), allowed because bsecret
is green field.

## 3. Rulings (all ruled as recommended)

1. **The owner of a vault.** Version 2's plan (identity-root-design,
   section on governors) says a unit with no governor is governed by its own
   key, and naming a governor gives it more than one writer. Recommended:
   keep `org` as the vault's own key (its locks derive from it, as frozen),
   and add a governor field `[hall, origin]` (new key) that names the
   organization whose group keys the vault. Release then asks `enforce`
   (strict, R10) for `bsecret/release/<name>` in the governor, with the
   receipt kept with the release.
2. **The organization signer key goes.** Version 1 kept one key derived
   from the organization's identity in every group so any instance of the
   tooling could open. Version 2 has no identity key; each device is a
   member and opens with its own wallet. Recommended: drop `SignerWallet` and
   `ReleaserWallet`; a new device is added to the group (a new epoch), as
   borg's tooling does on pairing.
3. **Test builders.** bsecret needs v2 chains in its tests. Recommended: borg
   exports a small test kit (`borgtest`, from `internal/readertest` and
   `internal/vectors2`), so bsecret and the other apps do not copy borg's
   builders.

## 4. Order

1. bcommon v0.53.0 (this change: Go module and the host's vendored tarball).
2. The three rulings, and borg's test kit.
3. The record change (governor), with new vectors.
4. vread, engine and cmd on `reader.Reader`, `hostclient`, `nodespend`; the
   test host on the kit; the release path on `enforce`.

## 5. State

Steps 1 to 4 are done. `enroll approve` runs borg's version 2 command
(`org add <key> -group <group>`), and the quickstart walks version 2 end
to end: an organization, a vault, a member served, a stranger refused, a
machine enrolled. Open:

- The TypeScript host refuses private crypts: it has no borg version 2
  reader. The Go module reads each governor through borg's reader.
- The end-to-end reference host test is still version 1.
- `serve` decrypts a value before its release check, because the value's
  name is inside the payload.
