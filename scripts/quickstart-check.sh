#!/usr/bin/env bash
# QUICKSTART.md, run as written, in a throwaway compose project of
# deploy/quickstart/compose.yaml: the local chain, two hosts on the
# overlay-engine image with the borg and bsecret modules, and one wallet
# per person or machine (org, alice, build, stranger). The organization
# (borg) with a group of org and alice and a role that releases its
# secrets; a vault on the group and a secret in it; the secret served to
# alice and refused to the stranger; the build machine enrolled, the vault
# re-keyed to the group's new epoch, and the secret served to the machine.
#
#   scripts/quickstart-check.sh
#
# Needs Docker with Compose. It builds the people's image and the chain
# from this checkout and pulls the host image. Everything it creates
# (containers, network, volumes, the images it built) is removed at the
# end, pass or fail. No private key or secret but the sample value is
# printed.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
project=bsecret-quickstart-check-$$
compose_file=$here/deploy/quickstart/compose.yaml
work=$(mktemp -d)

dc() { docker compose -p "$project" -f "$compose_file" "$@"; }
as() { local who=$1; shift; dc exec -T "$who" "$@"; }
cleanup() {
	dc down -v --rmi local --remove-orphans >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT
step() { printf '\n== %s\n' "$*"; }
fail() {
	echo "quickstart-check: $*" >&2
	dc logs --no-color --tail 40 >&2 || true
	exit 1
}
cd "$work"

# The flags the organization's borg home keeps (QUICKSTART.md, step 3).
FLAGS=(-hall example_qzxkvbmwtr -wallet http://127.0.0.1:3301
	-hosts http://host-a:8280,http://host-b:8280
	-chain asset:http://chain:8080 -header-url http://chain:8080
	-settle rpc:http://chain:8080/rpc -devchain)

step "1. start everything"
dc up -d --build --wait --quiet-pull || fail "the project did not come up healthy"

step "2. pay the organization: its wallet (borg) and its bsecret home"
as org devchain fund -chain http://chain:8080 -wallet http://127.0.0.1:3301 -sats 1000000 | tee fund.txt
grep -q '^paid 1000000 sat to the wallet of [0-9a-f]\{66\} .*the wallet took it$' fund.txt || fail "devchain fund"

step "3. homes: borg for the organization, bsecret for everyone"
as org borg "${FLAGS[@]}" init | tee borg-init.txt
for m in org alice build stranger; do as $m bsecret init | tee init-$m.txt; done
key() { sed -n 's/^identity *\([0-9a-f]\{66\}\)$/\1/p' "init-$1.txt"; }
ORG=$(key org) ALICE=$(key alice) BUILD=$(key build) STRANGER=$(key stranger)
[ -n "$ORG" ] && [ -n "$ALICE" ] && [ -n "$BUILD" ] && [ -n "$STRANGER" ] || fail "bsecret init printed no identity"
grep -q "^root *$ORG " borg-init.txt || fail "the borg home and the bsecret home do not share the wallet's key"
as org bsecret fund | tee bsecret-fund.txt
grep -q '^pool after: ' bsecret-fund.txt || fail "bsecret fund"

step "4. the organization, its group, a role that releases secrets"
as org borg org create 'Example Organization' | tee create.txt
ORIGIN=$(sed -n 's/^origin *\([0-9a-f]\{72\}\)$/\1/p' create.txt)
[ -n "$ORIGIN" ] || fail "org create printed no origin"
as org borg group create engineering -member "$ORG" -member "$ALICE" | tee group.txt
# Three members: borg (v0.15.0 on) adds the root's custody key to every group.
grep -q 'engineering epoch 0, 3 members$' group.txt || fail "group create"
as org borg role define reader -permission 'bsecret/release/*' | tee role.txt
as org borg bind reader -to engineering | tee bind.txt
grep -q 'kind 0 role reader$' role.txt && grep -q 'kind 1 role reader$' bind.txt || fail "role define, bind"

step "5. a vault on the group, and a secret"
dc exec -T -e "BSECRET_ORIGIN=$ORIGIN" org bsecret vault create engineering -name ops | tee vault.txt
grep -q '^name    ops$' vault.txt && grep -q '^host http://host-b:8280: took 1 object(s), missed 0$' vault.txt || fail "vault create"
printf 'hunter2' | as org bsecret put db/password | tee put.txt
grep -q '^secret  db/password version 1 .*(created)$' put.txt && grep -q '^host http://host-b:8280: took 2 object(s), missed 0$' put.txt || fail "put"

step "6. served to alice, refused to the stranger"
[ "$(as alice bsecret -org "$ORG" get db/password 2>alice.txt)" = hunter2 ] || { cat alice.txt; fail "alice did not read db/password"; }
cat alice.txt
grep -q 'read as a member: anchored, current$' alice.txt || fail "alice's read is not current"
rc=0; as stranger bsecret -org "$ORG" get db/password >stranger.txt 2>&1 || rc=$?
cat stranger.txt
[ "$rc" = 1 ] && grep -q 'DENIES the release of db/password' stranger.txt || fail "the stranger was not refused (exit $rc)"
grep -q hunter2 stranger.txt && fail "the stranger read the value"

step "7. a machine enrolls, the vault follows the group, the machine reads"
as build bsecret -org "$ORG" enroll request -label build-1 | tee request.txt
REQUEST=$(grep '^bsecret-join-v1\.' request.txt)
[ -n "$REQUEST" ] || fail "enroll request printed no request"
as org bsecret enroll approve "$REQUEST" | tee approve.txt
grep -q "^grant *$BUILD$" approve.txt && grep -q 'engineering epoch 1, 4 members$' approve.txt || fail "enroll approve"
as build bsecret -org "$ORG" enroll wait -timeout 2m -poll 2s | tee wait.txt
grep -q '^enrolled ' wait.txt || fail "enroll wait"
rc=0; as org bsecret due >due.txt 2>&1 || rc=$?
cat due.txt
[ "$rc" = 3 ] && grep -q 'BEHIND' due.txt || fail "the vault is not reported behind the group (exit $rc)"
as org bsecret rotate -same-all | tee rotate.txt
grep -q '^epoch   1 acknowledged' rotate.txt && grep -q '^rekeyed db/password: the same value under epoch 1$' rotate.txt || fail "rotate"
[ "$(as build bsecret -org "$ORG" get db/password 2>build.txt)" = hunter2 ] || { cat build.txt; fail "the machine did not read db/password"; }
cat build.txt
[ "$(as alice bsecret -org "$ORG" get db/password 2>/dev/null)" = hunter2 ] || fail "alice no longer reads db/password"

echo
echo "quickstart-check: ok"
