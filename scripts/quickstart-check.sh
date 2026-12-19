#!/usr/bin/env bash
# The quickstart's compose project, smoke-checked: the local chain starts,
# and the bsecret and borg commands run in their images and are the
# version 2 commands (bsecret reads borg version 2; borg v0.14.0 holds no
# key and needs a BRC-100 wallet).
#
# QUICKSTART.md still walks bsecret 0.10.0 on borg version 1, and is out of
# date: a version 2 walk needs version 2 hosts (overlay-engine with the borg
# and bsecret Go modules; borg's TypeScript host is version 1 only) and a
# BRC-100 wallet that runs on the devchain. Until both exist, the check is
# this smoke (docs/borg-v2-port.md).
#
#   scripts/quickstart-check.sh
#
# Needs the images the compose file names for the chain and the two
# commands: this repository's (make docker-build) and borg's command image.
# COMPOSE names the compose command (default "docker compose", else Compose
# from the docker:cli image with the work directory mounted where it is).
# Everything it creates, volumes included, is removed at the end, pass or
# fail.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
project=bsecret-quickstart-check-$$
cp "$here/deploy/quickstart/compose.yaml" "$work/"
cd "$work"
if [ -n "${COMPOSE:-}" ]; then
	compose=$COMPOSE
elif docker compose version >/dev/null 2>&1; then
	compose="docker compose"
else
	compose="docker run --rm -i -v /var/run/docker.sock:/var/run/docker.sock -v $work:$work -w $work docker:cli compose"
fi

dc() { $compose -p "$project" "$@"; }
borg() { local who=$1; shift; dc run --rm -T -e "BORG_HOME=/home/nonroot/.borg/$who" borg "$@"; }
bs() { local who=$1; shift; dc run --rm -T -e "BSECRET_HOME=/home/nonroot/.bsecret/$who" bsecret "$@"; }
cleanup() {
	dc --profile cli down -v --remove-orphans >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT
step() { printf '\n== %s\n' "$*"; }
fail() {
	echo "quickstart-check: $*" >&2
	dc logs --no-color --tail 40 >&2 || true
	exit 1
}

step "1. the local chain"
dc up -d chain

step "2. the version 2 commands"
bs org version | tee bs-version.txt
grep -q '^bsecret ' bs-version.txt || fail "bsecret version printed nothing"
bs org -h 2>&1 | grep -q -- '-hall-hosts' || fail "bsecret -h is not the version 2 usage"
borg org version | tee borg-version.txt
grep -q '^borg ' borg-version.txt || fail "borg version printed nothing"
borg org -h 2>&1 | grep -q 'org add <key>' || fail "borg -h is not the version 2 usage"

echo
echo "quickstart-check: ok (version 2 commands; the full walk waits for version 2 hosts and a devchain wallet)"
