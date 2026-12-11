#!/bin/sh
set -eu

kind=$1
case "$kind" in
    proven) variable=MIDEN_VALIDATOR_PROVEN_FIXTURE ;;
    deferred) variable=MIDEN_VALIDATOR_DEFERRED_FIXTURE ;;
    *) exit 1 ;;
esac

# Nextest has no teardown hook. The system temporary directory owns successful fixtures;
# a fresh directory prevents concurrent runs from sharing or overwriting them.
fixture_dir=$(mktemp -d "${TMPDIR:-/tmp}/miden-validator-$kind.XXXXXXXX")
trap 'rm -rf "$fixture_dir"' EXIT HUP INT TERM
unset MIDEN_VALIDATOR_PROVEN_FIXTURE MIDEN_VALIDATOR_DEFERRED_FIXTURE
MIDEN_FIXTURE_OUTPUT="$fixture_dir" MIDEN_FIXTURE_KIND="$kind" \
    cargo test -p miden-validator --all-features --lib \
    server::validator_service::tests::generate_nextest_fixture -- --ignored --exact
printf '%s=%s\n' "$variable" "$fixture_dir" >> "$NEXTEST_ENV"
trap - EXIT HUP INT TERM
