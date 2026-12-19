# Quickstart

bsecret keeps an organization's secrets on overlay hosts that hold only
ciphertext. Who may read is decided by a borg organization: a vault is
keyed to one of its groups, and the organization's policy releases each
secret to the group's members. Every key lives in a BRC-100 wallet, one
per person or machine.

Two ways in. **In the local sandbox** (below) everything runs on one
machine with Docker, and a stand-in chain pays for it, so no coin is
needed. **On a network** you use your own wallets and overlay hosts that
carry your hall and your crypt.

## The local sandbox

In about ten minutes, on one machine: start a stand-in chain, two overlay
hosts and one wallet per person; create an organization and a group; put
a secret in a vault on the group; watch it served to a member and refused
to a stranger; then enroll a build machine and watch it read too.

You need [Docker](https://docs.docker.com/get-docker/) with Compose and a
checkout of this repository. Nothing the stand-in chain makes is money: it
is for trying bsecret, never for a network.

What runs (`deploy/quickstart/compose.yaml`):

| Service | What it is |
| --- | --- |
| `chain` | a stand-in chain: node, broadcaster and header source in one; it mines every transaction at once |
| `host-a`, `host-b` | two overlay hosts (the `overlay-engine` image) with the borg and bsecret modules, carrying the hall `example_qzxkvbmwtr` and the crypt `example_hmqzvtkwrx` |
| `org` | the organization: its wallet is the organization's root and the vault's owner |
| `alice` | a member |
| `build` | a build machine that enrolls itself |
| `stranger` | someone who is not a member |

Each of the last four is a container with a BRC-100 wallet and the
`bsecret` and `borg` commands beside it. A wallet answers only inside its
own container, so every command runs there: `docker compose exec alice
bsecret ...` is Alice at work. bsecret's settings (hosts, crypt, hall,
vault `ops`, chain) are in the compose file already.

### 1. Start everything

```console
$ cd deploy/quickstart
$ docker compose up -d --build --wait
```

The first run builds the wallet and the chain (a few minutes) and pulls the
host image. `--wait` returns once the hosts and the wallets answer.

### 2. Pay the organization

The organization pays two kinds of fees: borg's, from its wallet, and
bsecret's, from a coin pool in its bsecret home. The stand-in chain pays
the wallet as any payer would, and mines block rewards to the pool.

```console
$ docker compose exec org devchain fund -chain http://chain:8080 -wallet http://127.0.0.1:3301 -sats 1000000
paid 1000000 sat to the wallet of 03… in 4f1c…, mined at height 801; the wallet took it
```

Members and machines need no coin.

### 3. Homes

The organization makes a borg home, with the settings it keeps. Everyone
makes a bsecret home around their own wallet's key:

```console
$ docker compose exec org borg -hall example_qzxkvbmwtr -wallet http://127.0.0.1:3301 \
    -hosts http://host-a:8280,http://host-b:8280 -chain asset:http://chain:8080 \
    -header-url http://chain:8080 -settle rpc:http://chain:8080/rpc -devchain init
$ for who in org alice build stranger; do docker compose exec $who bsecret init; done
created /home/nonroot/.bsecret around the identity key of the wallet at http://127.0.0.1:3301
identity     03…
...
$ docker compose exec org bsecret fund
```

Keep the organization's and Alice's identity keys:

```console
$ ORG=<the org identity key>
$ ALICE=<Alice's identity key>
```

### 4. The organization, its group, and who may read

```console
$ docker compose exec org borg org create 'Example Organization'
hall     example_qzxkvbmwtr
origin   9a3e…00000000
$ ORIGIN=<the origin line>
$ docker compose exec org borg group create engineering -member $ORG -member $ALICE
$ docker compose exec org borg role define reader -permission 'bsecret/release/*'
$ docker compose exec org borg bind reader -to engineering
```

The group's members hold its key; the organization is one of them too,
because it writes the secrets, and borg adds the organization's custody
key to every group as well. The role `reader` releases every secret,
and the binding gives it to the group.

### 5. A vault, and a secret

```console
$ docker compose exec -e BSECRET_ORIGIN=$ORIGIN org bsecret vault create engineering -name ops
...
vault   6a5e…
name    ops
crypt   example_hmqzvtkwrx
group   7f13… in hall example_qzxkvbmwtr
...
$ printf 'hunter2' | docker compose exec -T org bsecret put db/password
...
secret  db/password version 1 label confidential epoch 0: carrier 3fe5… (created)
...
```

`BSECRET_ORIGIN` names the organization the vault belongs to; the vault
remembers it afterwards. The hosts hold only ciphertext.

### 6. Served to a member, refused to a stranger

```console
$ docker compose exec alice bsecret -org $ORG get -show db/password
release bsecret/release/db/password allowed by the governor 9a3e…; its receipt is kept
vault   6a5e… ops seq 1: settled at epoch 0
hunter2
latest  seq 1 is the latest: its output is unspent per the node
secret  db/password version 1 label confidential epoch 0, read as a member: anchored, current
$ docker compose exec stranger bsecret -org $ORG get db/password
bsecret: the governor 9a3e…00000000 DENIES the release of db/password to this key (not-held): it is not read
```

`-show` writes the value to a terminal; piped, it is written without it.
Alice's read checks every answer of both hosts against the chain's
headers, asks the organization's policy, and opens the value with her own
wallet. The stranger is refused (exit 1), and reads nothing.

### 7. A machine enrolls

A machine asks to join with a key made where it runs, the owner approves
in one step, and the machine waits for its membership. No private key
travels.

```console
$ docker compose exec build bsecret -org $ORG enroll request -label build-1
key          02…
fingerprint  8f2e-89a2-5a00-88d2   (the owner compares this before approving)
give the owner the line below; they run: bsecret enroll approve '<line>'; then: bsecret enroll wait
bsecret-join-v1.eyJ2…
$ docker compose exec org bsecret enroll approve 'bsecret-join-v1.eyJ2…'
request     02… joins vault 6a5e… ops (group 7f13…) in hall example_qzxkvbmwtr
fingerprint 8f2e-89a2-5a00-88d2
label       build-1 (a claim)
running     borg -hall example_qzxkvbmwtr org add 02… -group 7f13…
approved    the machine picks up its membership with: bsecret enroll wait
$ docker compose exec build bsecret -org $ORG enroll wait
enrolled    a member of group 7f13… in hall example_qzxkvbmwtr, epoch 1's key opens with this key
```

Adding a member began a new epoch of the group, with a fresh key. The
vault still holds its secret under the old one, so `bsecret due` reports
it behind, and the owner re-keys:

```console
$ docker compose exec org bsecret due
vault   6a5e… ops seq 1: BEHIND: it acknowledges epoch 0 and the group is at epoch 1
$ docker compose exec org bsecret rotate -same-all
epoch   1 acknowledged: the group began it at height 919 (a rotation)
rekeyed db/password: the same value under epoch 1
...
$ docker compose exec build bsecret -org $ORG get -show db/password
hunter2
```

### 8. Clean up

```console
$ docker compose down -v
```

`scripts/quickstart-check.sh` runs these steps and checks each outcome; CI
runs it on every change.

## On a network

You need:

- A borg organization with a group ([borg's quickstart](https://github.com/lightwebinc/borg/blob/main/QUICKSTART.md)),
  whose root wallet is the vault's owner and a member of the group, and a
  role holding `bsecret/release/*` bound to the group.
- Two or more overlay hosts that carry the hall and the crypt: the
  `overlay-engine` image with the borg and bsecret modules
  ([docs/host.md](docs/host.md)).
- A little BSV for the owner's bsecret home: about 20,000 sat covers a
  vault and about ninety versions ([limits.md](docs/limits.md)).

```console
$ cat > ~/.bsecret/config <<'CONF'
network    = main
mode       = unicast
wallet     = wire:json+http://127.0.0.1:3321
hosts      = https://host-a.example.com,https://host-b.example.com
hall       = example_<suffix>
CONF
$ bsecret init                     # around the wallet's identity key
$ bsecret fund -txid <txid>        # a payment you sent to the fund address it printed
$ bsecret crypt new example        # give the printed BSECRET_CRYPTS line to your hosts
$ echo 'crypt = example_<suffix>' >> ~/.bsecret/config
$ echo 'origin = <the organization's origin>' >> ~/.bsecret/config
$ bsecret vault create engineering -name ops
$ bsecret -vault ops put db/password < new-password.txt
```

Each member makes a home around their own wallet (`bsecret init`, no coin
needed) and reads with `bsecret -org <owner key> -vault ops get db/password`.
Every command and setting is in [docs/usage.md](docs/usage.md) and
[docs/configuration.md](docs/configuration.md).
