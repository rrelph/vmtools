#!/usr/bin/env bash
# build.sh — the prebuilt vmt-unlock of a release, the same bytes whoever
# builds it.
#
#   release/build.sh OUT           writes two files and their SHA256SUMS:
#                                    vmt-unlock-macos, for both processors
#                                    vmt-unlock-linux-x86_64, static
#
# The same bytes come from any x86_64 Linux machine (or container) with rustup
# and a C compiler to link with. Run it there, from a checkout of the
# release's tag, and compare OUT/SHA256SUMS with the release's. Other machines
# build working files that differ: cargo puts the kind of machine it runs on
# into the names it makes up.
#
# What else could differ between two machines, and does not get in: the compiler is
# one exact version, which rustup fetches; the libraries are Cargo.lock's; the
# linker is the one that comes with the compiler, not the machine's; folder
# names are replaced; the Mac system version built for is fixed, and Apple's
# system library is known by the list of names in release/macos/.
set -euo pipefail

RUST=1.93.1
[ $# = 1 ] || { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
mkdir -p "$1"
OUT="$(cd "$1" && pwd)"
SRC="$(cd "$(dirname "$0")/.." && pwd)"
[ "$(uname -sm)" = "Linux x86_64" ] \
    || echo "build.sh: not x86_64 Linux: the files will work, but will not be the release's bytes" >&2
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

MACS="x86_64-apple-darwin aarch64-apple-darwin"
LINUX=x86_64-unknown-linux-musl

rustup toolchain install "$RUST" --profile minimal --no-self-update --target "${MACS// /,},$LINUX" >&2
SYSROOT="$(rustc "+$RUST" --print sysroot)"
# Nothing from the caller's own cargo settings or environment.
unset RUSTC_WRAPPER CARGO_BUILD_RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
export CARGO_TARGET_DIR="$T/target" CARGO_INCREMENTAL=0 MACOSX_DEPLOYMENT_TARGET=11.0
MAP="--remap-path-prefix=$SRC=/vmtools --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
MAP="$MAP --remap-path-prefix=$SYSROOT=/rust --remap-path-prefix=$T=/build"
# -S: no debug entries. They name files under $T, and the Mac file's build ID
# is made from them, though they are stripped afterwards.
MAC_LINK="-Clinker-flavor=ld64.lld -Clink-arg=-S -Clink-arg=-L$SRC/release/macos"
LINUX_LINK="-Clinker-flavor=ld.lld -Ctarget-feature=+crt-static"

# Only what is for the target gets the flags: build scripts and macros run
# here, and are linked as this machine links.
build() {  # build <target> <flags>
    (cd "$SRC/attest" && RUSTFLAGS="$MAP -Clinker=rust-lld $2" \
        cargo "+$RUST" build --release --locked -p vmt-unlock --target "$1" >&2)
    cp "$T/target/$1/release/vmt-unlock" "$T/$1"
}
for t in $MACS; do build "$t" "$MAC_LINK"; done
build "$LINUX" "$LINUX_LINK"

# One Mac file for both processors: what `lipo -create` makes, which only a
# Mac has. A header (the magic number and how many), then for each its
# processor, where it starts, its size and its alignment; all numbers are
# big-endian, and each starts on a 16 KiB boundary.
be32() { local h; for h; do h="$(printf '%08x' "$h")"; printf '%b' "\\x${h:0:2}\\x${h:2:2}\\x${h:4:2}\\x${h:6:2}"; done; }
intel="$T/x86_64-apple-darwin" arm="$T/aarch64-apple-darwin"
n_intel="$(($(wc -c < "$intel")))" n_arm="$(($(wc -c < "$arm")))"
at_arm="$(((16384 + n_intel + 16383) / 16384 * 16384))"
{
    be32 0xcafebabe 2
    be32 0x01000007 3 16384 "$n_intel" 14
    be32 0x0100000c 0 "$at_arm" "$n_arm" 14
    head -c "$((16384 - 48))" /dev/zero
    cat "$intel"
    head -c "$((at_arm - 16384 - n_intel))" /dev/zero
    cat "$arm"
} > "$OUT/vmt-unlock-macos"
cp "$T/$LINUX" "$OUT/vmt-unlock-linux-x86_64"

cd "$OUT"
chmod 755 vmt-unlock-macos vmt-unlock-linux-x86_64
sums() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
sums vmt-unlock-macos vmt-unlock-linux-x86_64 | tee SHA256SUMS
