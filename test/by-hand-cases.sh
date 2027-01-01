#!/usr/bin/env bash
# by-hand-cases.sh <dir> — run docs/unlock-by-hand.sh on saved cases, and
# compare each verdict with what vmt-unlock's own code said of it. For a
# machine with no Rust, such as a Mac: where there is Rust,
#
#   cd attest && BY_HAND_KEEP=<dir> cargo test --locked -p vmt-unlock by_hand
#
# makes the cases, each a folder with the evidence, a config and `expected`.
set -euo pipefail
[ $# = 1 ] && [ -d "$1" ] || { echo "usage: by-hand-cases.sh <dir>" >&2; exit 2; }
script="$(cd "$(dirname "${BASH_SOURCE[0]}")/../docs" && pwd)/unlock-by-hand.sh"
n=0 bad=0
while IFS= read -r f; do
    d="$(dirname "$f")"
    read -r -a args < "$d/args" || true
    rc=0; out="$("$script" ${args[@]+"${args[@]}"} --verify "$d" "$d/config" 2>&1)" || rc=$?
    got="$(echo "status $rc"; printf '%s\n' "$out" | awk '/^  \[(PASS|FAIL)\]/ {
        n = substr($0, 9) + 0; print "check " n ": " ($1 == "[PASS]" ? 0 : split($0, a, "; ")) " wrong"}')"
    n=$((n + 1))
    if [ "$got" != "$(cat "$f")" ]; then
        bad=$((bad + 1)); printf 'DISAGREES: %s\nexpected:\n%s\ngot:\n%s\n\n' "$d" "$(cat "$f")" "$out"
    fi
done < <(find "$1" -name expected | sort)
echo "$n cases, $bad disagree"
[ "$n" -gt 0 ] && [ "$bad" = 0 ]
