#!/usr/bin/env bash
# master/build.sh — build the master image: the system a new VM starts as.
#
#   usage: sudo build.sh --out <dir> [--snapshot <YYYYMMDDTHHMMSSZ>]
#
# Anyone who runs this gets the same image, bit for bit, and so the same
# fingerprint: that is how you check that the image we publish is Ubuntu's
# packages and the settings in this folder, and nothing else. It needs a
# 64-bit Intel or AMD Linux machine with root, mmdebstrap and Ubuntu's
# archive keyring (apt install mmdebstrap ubuntu-keyring), about 8 GB of
# disk, and the network. It works in a folder of its own under <dir> and
# removes it; it changes nothing else.
#
# - Every package comes from Ubuntu's archive as it was at one moment
#   (snapshot.ubuntu.com), with Ubuntu's signatures checked as usual.
# - The tools that make the image come from the same moment: they are
#   installed in a throwaway root first, and everything after that runs
#   inside it, so what your machine has installed does not matter.
# - Every date is the snapshot's, and every ID and salt is derived from it.
#
# Writes <dir>/master.img, an ext4 file system followed by its dm-verity hash
# tree, and <dir>/manifest. The manifest's `image` line is the fingerprint:
#
#   image <blocks>:<salt>:<root hash>
#
# the number of 4096-byte blocks, and the salt and root hash of the tree.
# Stage 0 copies a block to a VM's disk only if it checks against the line
# the VM's owner sent.
set -euo pipefail

die() { echo "build.sh: $*" >&2; exit 1; }
SNAPSHOT=20261231T000000Z
OUT=""
while [ $# -gt 0 ]; do
    case "$1" in --out|--snapshot) [ $# -ge 2 ] || die "$1 needs a value" ;; esac
    case "$1" in
        --out) OUT="$2"; shift 2 ;;
        --snapshot) SNAPSHOT="$2"; shift 2 ;;
        *) die "unknown argument: $1" ;;
    esac
done
[ -n "$OUT" ] || die "usage: sudo build.sh --out <dir> [--snapshot <YYYYMMDDTHHMMSSZ>]"
[[ "$SNAPSHOT" =~ ^([0-9]{4})([0-9]{2})([0-9]{2})T([0-9]{2})([0-9]{2})([0-9]{2})Z$ ]] \
    || die "--snapshot: a UTC time such as 20261231T000000Z"
[ "$(id -u)" = 0 ] || die "run with sudo: it installs packages into a root of its own"
[ "$(uname -m)" = x86_64 ] || die "needs a 64-bit Intel or AMD machine, not $(uname -m)"
command -v mmdebstrap > /dev/null || die "needs mmdebstrap (apt install mmdebstrap ubuntu-keyring)"
SOURCE_DATE_EPOCH="$(date -u -d "${SNAPSHOT:0:4}-${SNAPSHOT:4:2}-${SNAPSHOT:6:2} ${SNAPSHOT:9:2}:${SNAPSHOT:11:2}:${SNAPSHOT:13:2}" +%s)"
export SOURCE_DATE_EPOCH LC_ALL=C.UTF-8 TZ=UTC
unset LANG LANGUAGE
umask 022
exec < /dev/null    # nothing here reads the terminal, and nothing may wait on it
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

SALT="$(printf 'vmtrust-master-%s' "$SNAPSHOT" | sha256sum | cut -d' ' -f1)"
uuid() { printf 'vmtrust-master-%s-%s' "$1" "$SNAPSHOT" | sha256sum | sed -E 's/^(.{8})(.{4}).(.{3}).(.{3})(.{12}).*/\1-\2-4\3-8\4-\5/'; }
FS_UUID="$(uuid fs)"
IMAGE_SIZE=$((3 * 1024 * 1024 * 1024))
BLOCKS=$((IMAGE_SIZE / 4096))

mkdir -p "$OUT"; OUT="$(realpath "$OUT")"
WORK="$(mktemp -d "$OUT/work.XXXXXX")"
T="$WORK/tools"
cleanup() {
    local m
    for m in "$T/dev" "$T/sys" "$T/proc" "$T"; do
        ! mountpoint -q "$m" || umount "$m" || umount -l "$m" || true
    done
    if findmnt -rn -o TARGET | grep -F "$WORK" > /dev/null; then
        echo "build.sh: something is still mounted under $WORK; remove it by hand" >&2
    else
        rm -rf --one-file-system "$WORK"
    fi
}
trap cleanup EXIT

U="https://snapshot.ubuntu.com/ubuntu/$SNAPSHOT"
SOURCES=()
for s in resolute resolute-updates resolute-security; do
    # A snapshot's signature is for its day, so its end date has passed.
    SOURCES+=("deb [check-valid-until=no] $U $s main universe")
done

echo "build.sh: the tools, from $U" >&2
mkdir "$T"
setsid -w mmdebstrap --mode=root --variant=apt \
    --include=mmdebstrap,mount,e2fsprogs,libarchive13t64,cryptsetup-bin,ubuntu-keyring,ca-certificates,arch-test \
    resolute "$T" "${SOURCES[@]}" || die "making the tools' root failed (above)"
# mmdebstrap, inside, makes its mounts private, which needs its root to be one.
mount --bind "$T" "$T"
mount -t proc proc "$T/proc"
mount -t sysfs sysfs "$T/sys"
mount --bind /dev "$T/dev"
cp /etc/resolv.conf "$T/etc/resolv.conf"
mkdir "$T/build"
cp "$HERE/setup.sh" "$T/build/setup.sh"
include="$(grep -v '^#' "$HERE/packages" | paste -sd,)"

ENV=(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LC_ALL=C.UTF-8 TZ=UTC
     SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" E2FSPROGS_FAKE_TIME="$SOURCE_DATE_EPOCH")
for v in http_proxy https_proxy no_proxy; do [ -z "${!v:-}" ] || ENV+=("$v=${!v}"); done
echo "build.sh: the system" >&2
# /sys is left out while packages are installed: it describes the machine
# doing the build, and keyboard-configuration, for one, looks there for a USB
# keyboard and records what it finds.
# shellcheck disable=SC2016  # $1 is mmdebstrap's to fill in: the image's root
chroot "$T" "${ENV[@]}" setsid -w mmdebstrap --mode=root --variant=apt --format=tar \
    --skip=chroot/mount/sys --include="$include" \
    --customize-hook='chroot "$1" sh -s < /build/setup.sh' \
    --customize-hook='chroot "$1" dpkg-query -W -f="\${Package} \${Version}\n" > /build/installed' \
    resolute /build/root.tar "${SOURCES[@]}" 2>&1 | tee "$WORK/log" >&2 \
    || die "installing the system failed (above)"
# Matching builds can still be wrong: with /proc missing, packages install,
# say nothing, and leave their databases and the initrd cut short.
if grep -v 'chroot/mount/sys' "$WORK/log" \
    | grep -iE '(cannot|failed to|unable to|skipping|not) .*mount|mount.*(failed|skipp)' >&2; then
    die "a mount was missing while packages were installed: the image would be incomplete"
fi
tar -tf "$T/build/root.tar" > "$WORK/files"
for f in ./boot/vmlinuz ./boot/initrd.img ./usr/lib/systemd/catalog ./etc/fstab; do
    grep -qxE "$f/?" "$WORK/files" || die "the image has no $f"
done

echo "build.sh: the file system and its fingerprint" >&2
truncate -s "$IMAGE_SIZE" "$T/build/master.img"
chroot "$T" "${ENV[@]}" mke2fs -q -t ext4 -b 4096 -m 0 -L vmroot -U "$FS_UUID" \
    -E "hash_seed=$FS_UUID,lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0" \
    -d /build/root.tar /build/master.img "$BLOCKS"
ROOT_HASH="$(chroot "$T" "${ENV[@]}" veritysetup format --no-superblock --data-blocks="$BLOCKS" \
    --hash-offset="$IMAGE_SIZE" --salt="$SALT" /build/master.img /build/master.img \
    | sed -n 's/^Root hash:[[:space:]]*//p')"
[[ "$ROOT_HASH" =~ ^[0-9a-f]{64}$ ]] || die "veritysetup gave no root hash"

{
    echo "# The master image (master/build.sh). Values run to the end of the line."
    echo "format 1"
    echo "snapshot $SNAPSHOT"
    echo "image $BLOCKS:$SALT:$ROOT_HASH"
    echo "master.img.size $(stat -c %s "$T/build/master.img")"
    echo "master.img.sha256 $(sha256sum < "$T/build/master.img" | cut -d' ' -f1)"
    echo "packages.sha256 $(sha256sum < "$HERE/packages" | cut -d' ' -f1)"
    echo "setup.sha256 $(sha256sum < "$HERE/setup.sh" | cut -d' ' -f1)"
    sort "$T/build/installed" | sed 's/^/package /'
} > "$WORK/manifest"
mv "$T/build/master.img" "$OUT/master.img"
mv "$WORK/manifest" "$OUT/manifest"
[ -z "${SUDO_UID:-}" ] || chown "$SUDO_UID:${SUDO_GID:-0}" "$OUT/master.img" "$OUT/manifest"
echo "image $BLOCKS:$SALT:$ROOT_HASH"
