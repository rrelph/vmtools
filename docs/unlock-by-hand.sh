#!/usr/bin/env bash
# unlock-by-hand.sh — what vmtrust does, with ordinary tools: bash, ssh,
# ssh-keygen, openssl, curl, od, dd, sed, awk. It makes the same ten checks,
# numbered the same, and gives the same verdict, so an owner who would rather
# not trust our program can read this one and get the same result, less
# conveniently (docs/unlock-exchange.md, "Doing it with standard commands").
#
#   unlock-by-hand.sh [options] <config>
#                         attest, check, and only then unlock
#   unlock-by-hand.sh [options] --verify <dir> <config>
#                         check saved evidence and send nothing. <dir> holds
#                         nonce.bin, report.bin, session-hostkey.pub and
#                         vcek.der (or vcek.pem), as vmtrust keeps them
#
#   unlock-by-hand.sh [options] --provision --hostname NAME --login-user NAME
#                     [--login-key FILE] [--password-file FILE]
#                     [--image B:S:H] <config>
#                         a new VM, once: attest, check, then show what will
#                         be sent, ask you to choose your account's password
#                         and a disk passphrase, and have the VM make its
#                         encrypted disk from the master image and start it
#
#   --min-abi MAJ.MIN     minimum guest policy ABI (default 0.0)
#   --no-smt              refuse a policy that allows SMT
#   --chip-id HEX         accept only this chip (repeat for more than one)
#   --key-file FILE       read the disk passphrase from FILE, byte for byte;
#                         otherwise it is asked for once every check has passed
#   --save DIR            keep the evidence in DIR (on a failed check it is
#                         kept anyway, in ./unlock-by-hand-evidence-<time>)
#
# <config> is vmtrust's own file, ~/.config/vmtrust/<server>/config:
# host, port, user, jump, identity, certificate, unlock-key, min-tcb,
# measurement and image. UNLOCK_BY_HAND_VCEK=<file> uses an AMD certificate (DER) you
# already have instead of fetching it; it is checked just the same.
#
# Exit status, as vmtrust's: 0 unlocked (or, with --verify, every check
# passed); 1 a check failed, nothing sent; 2 usage or configuration;
# 3 connection or protocol error, nothing sent; 4 the VM did not unlock.
#
# A test runs this and vmtrust on the same good and bad reports and fails
# if they disagree (attest/vmtrust/src/by_hand.rs). What vmtrust has
# and this does not: --step's explanations (though this too shows what it is
# about to send before a --provision), a cache of AMD's certificates, a look at
# your own certificate before it connects, and a wait, once the VM is unlocked,
# until you can log in.
#
# For bash 3.2 and later, and OpenSSL or LibreSSL: what a Mac comes with.
set -euo pipefail
export LC_ALL=C   # bytes, not characters, everywhere below

SENT="the disk passphrase was not sent"
CLEAN=0
die() { local c="$1"; shift; CLEAN=1; echo "unlock-by-hand: $*" >&2; exit "$c"; }

# A private folder for the evidence, the connection's socket and its
# known_hosts. It goes when this ends, and the connection with it.
W="$(mktemp -d)"; chmod 700 "$W"
CONNECTED=0
finish() {
    local c=$?
    [ "$CONNECTED" = 0 ] || "${SSH[@]}" -O exit "$DEST" 2>/dev/null || true
    rm -rf "$W"
    [ "$CLEAN" = 1 ] || echo "unlock-by-hand: stopped unexpectedly (status $c); $SENT" >&2
}
trap finish EXIT

# --------------------------------------------------------------- helpers ---
# part <file> <offset> <length>: those bytes.
part() { dd if="$1" bs=1 skip="$(($2))" count="$(($3))" 2>/dev/null; }
# hex <file> <offset> <length>: those bytes as lowercase hex, in file order.
hex() { od -An -tx1 -v -j "$(($2))" -N "$(($3))" "$1" | tr -d ' \n'; }
# reversed: hex on stdin, its bytes in the opposite order.
reversed() { fold -w2 | awk '{a[NR] = $0} END {for (i = NR; i; i--) printf "%s", a[i]}'; }
# num <file> <offset> <length>: a little-endian number. Eight bytes with the
# top bit set come out negative, but every bit is still where it should be.
num() { echo "$((16#$(hex "$1" "$2" "$3" | reversed)))"; }
# unhex: hex on stdin to bytes (bash's own printf makes any byte).
unhex() { local h; h="$(tr -d ' \n')"; printf '%b' "$(printf '%s' "$h" | sed 's/../\\x&/g')"; }
lower() { tr 'A-F' 'a-f'; }
size() { wc -c < "$1" | tr -d ' '; }
sha() { openssl dgst "-$1" -r | cut -d' ' -f1; }
# is_hex <text> <digits>: exactly that many hex digits.
is_hex() { [ "${#1}" = "$2" ] && case "$1" in *[!0-9a-fA-F]*) false ;; esac; }
# u8 <text>: 0 to 255 in decimal, printed without leading zeros.
u8() {
    local v="${1#+}"
    case "$v" in ''|*[!0-9]*) return 1 ;; esac
    v="$(printf '%s' "$v" | sed 's/^0*\(.\)/\1/')"
    [ "${#v}" -le 3 ] && [ "$v" -le 255 ] && echo "$v"
}
# same <a> <b>: equal, and not because both are missing.
same() { [ -n "$1" ] && [ "$1" = "$2" ]; }
# key_hex: the wire form, as hex, of the one ssh-ed25519 public key line on
# stdin. Fails on any other key type, and on base64 that is not exactly what
# encoding those bytes gives.
key_hex() {
    local t b h
    read -r t b _ <<< "$(tr "\r" " ")" || return 1
    [ "$t" = ssh-ed25519 ] && [ "${#b}" = 68 ] || return 1
    h="$(printf '%s' "$b" | openssl base64 -d -A 2>/dev/null | od -An -tx1 -v | tr -d ' \n')" || return 1
    # string "ssh-ed25519", then a 32-byte string.
    is_hex "$h" 102 && [ "${h:0:38}" = 0000000b7373682d6564323535313900000020 ] || return 1
    [ "$(printf '%s' "$h" | unhex | openssl base64 -A)" = "$b" ] && echo "$h"
}
# key_file <file>: the same for a file with exactly one line that is not blank.
key_file() {
    [ "$(grep -c '[^[:space:]]' "$1" 2>/dev/null)" = 1 ] && grep '[^[:space:]]' "$1" | key_hex
}

# ---------------------------------------------------------------- config ---
C_host="" C_port="" C_user="" C_jump="" C_identity="" C_certificate="" C_unlock_key="" C_min_tcb="" C_image=""
MEASUREMENTS=""
read_config() {  # every line key = value; # starts a comment; no surprises
    local line k v n=0 seen=" " nb=$'\xc2\xa0'   # a pasted non-breaking space
    [ -r "$CONFIG" ] && [ ! -d "$CONFIG" ] || die 2 "cannot read $CONFIG"
    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        line="$(trim "${line%%#*}")"
        [ -n "$line" ] || continue
        case "$line" in *=*) ;; *) die 2 "$CONFIG:$n: expected key = value" ;; esac
        k="$(trim "${line%%=*}")"; v="$(trim "${line#*=}")"
        [ -n "$v" ] || die 2 "$CONFIG:$n: $k has no value"
        if [ "$k" = measurement ]; then
            is_hex "$v" 96 || die 2 "$CONFIG:$n: measurement: expected 96 hex digits, got $v"
            MEASUREMENTS="$MEASUREMENTS $(printf '%s' "$v" | lower)"
            continue
        fi
        case "$seen" in *" $k "*) die 2 "$CONFIG:$n: $k appears more than once" ;; esac
        seen="$seen$k "
        case "$k" in
            host) C_host="$v" ;;
            port) C_port="$v" ;;
            user) C_user="$v" ;;
            jump) C_jump="$v" ;;
            identity) C_identity="$(path "$v")" ;;
            certificate) C_certificate="$(path "$v")" ;;
            unlock-key) C_unlock_key="$(path "$v")" ;;
            min-tcb) C_min_tcb="$v" ;;
            image) C_image="$v" ;;
            *) die 2 "$CONFIG:$n: unknown key $k" ;;
        esac
    done < "$CONFIG"
    [ -n "$C_host" ] || die 2 "$CONFIG: no host"
    [ -n "$MEASUREMENTS" ] || die 2 "$CONFIG: at least one measurement is required"
    [ -n "$C_min_tcb" ] || die 2 "$CONFIG: min-tcb is required"
    [ -n "$C_unlock_key" ] || die 2 "$CONFIG: unlock-key is required"
    case "$C_port" in *[!0-9]*) die 2 "$CONFIG: port: a number" ;; esac
    [ "${#C_port}" -le 5 ] && [ "${C_port:-0}" -le 65535 ] || die 2 "$CONFIG: port: 65535 at most"

    local a b c d rest
    IFS=: read -r a b c d rest <<< "$C_min_tcb"
    case "$C_min_tcb" in *:*:*:*:*) rest="more" ;; esac
    [ -z "$rest" ] && a="$(u8 "$a")" && b="$(u8 "$b")" && c="$(u8 "$c")" && d="$(u8 "$d")" \
        || die 2 "$CONFIG: min-tcb: four numbers, bootloader:tee:snp:microcode"
    MIN_TCB="$a $b $c $d"
    UNLOCK_KEY="$(key_file "$C_unlock_key")" \
        || die 2 "$C_unlock_key: expected exactly one ssh-ed25519 public key"
}
trim() { printf '%s' "$1" | sed -E "s/^([[:space:]]|$nb)+//; s/([[:space:]]|$nb)+\$//"; }
path() {  # ~/ is your home; anything else not absolute is beside the config
    case "$1" in
        \~/*) printf '%s\n' "$HOME/${1#\~/}" ;;
        /*) printf '%s\n' "$1" ;;
        *) printf '%s\n' "$(dirname "$CONFIG")/$1" ;;
    esac
}

# ---------------------------------------------------------------- checks ---
# A check collects what is wrong and passes only if nothing is. Each test is
# written "right || wrong": a command that breaks, or a value that is
# missing, counts as wrong.
RAN="" FAILED=0 WHY="" VERDICT=failed
wrong() { WHY="$WHY${WHY:+; }$1"; }
result() {  # result <number> <name>
    RAN="$RAN $1"
    if [ -z "$WHY" ]; then printf '  [PASS] %2d. %s\n' "$1" "$2"
    else printf '  [FAIL] %2d. %s: %s\n' "$1" "$2" "$WHY"; FAILED=1; fi
    WHY=""
}

# The ARK and ASK for Milan, AMD's two signing certificates: the files
# vmtrust has built in, and their SHA-256 (attest/snp/src/certs.rs).
PINS="$(dirname "${BASH_SOURCE[0]}")/../attest/snp/pins"
ARK_SHA256=69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd
ASK_SHA256=67d303bd3905fd38db8b20e0793699870e7fa612eaad5dec358293fd8c0bac1b

# asn <der>: what the certificate is made of, one part a line, as
# offset|depth|header length|content length|type|value.
asn() {
    openssl asn1parse -inform DER -in "$1" 2>/dev/null | sed -n -E \
        's/^ *([0-9]+):d= *([0-9]+) +hl= *([0-9]+) +l= *([0-9]+) +[a-z]+: +([^:]*[^: ]) *(:(.*))?$/\1|\2|\3|\4|\5|\7/p'
}
PSS=06092a864886f70d01010a
SHA384_MGF1_48=a00f300d06096086480165030402020500a11c301a06092a864886f70d010108300d06096086480165030402020500a203020130
# signed_by <child> <issuer>: <child>.der is a certificate signed by the key
# of <issuer>.der, with RSA-PSS, SHA-384 and a 48-byte salt, and names it as
# its issuer. A certificate is three parts: what is signed, the signature's
# algorithm, and the signature. Leaves <child>.asn for later. (openssl
# verify could do this, but adds an opinion on dates: AMD's certificates
# are judged by who signed them and what for.)
signed_by() {
    local c="$1.der" i="$2.der" o h l ao ah al so sh sl
    asn "$c" > "$1.asn" && openssl x509 -inform DER -in "$i" -noout -pubkey > "$2.pub" 2>/dev/null || return 1
    [ "$(awk -F'|' '$2 == 1' "$1.asn" | grep -c .)" = 3 ] || return 1
    IFS='|' read -r o h l <<< "$(awk -F'|' '$2 == 1 && ++n == 1 {print $1 "|" $3 "|" $4}' "$1.asn")"
    IFS='|' read -r ao ah al <<< "$(awk -F'|' '$2 == 1 && ++n == 2 {print $1 "|" $3 "|" $4}' "$1.asn")"
    IFS='|' read -r so sh sl <<< "$(awk -F'|' '$2 == 1 && ++n == 3 && $5 == "BIT STRING" {print $1 "|" $3 "|" $4}' "$1.asn")"
    # The signature ends the file, in whole bytes: 512 of them after one that
    # says no bits are unused.
    [ "$sl" = 513 ] && [ "$((so + sh + sl))" = "$(size "$c")" ] && [ "$(hex "$c" "$((so + sh))" 1)" = 00 ] || return 1
    # The algorithm, spelled as AMD spells it: rsassaPss, SHA-384, MGF1 with
    # SHA-384, salt length 48 (the last 30), and in the ARK and ASK also the
    # trailer field's default, 1.
    case "$(hex "$c" "$ao" "$((ah + al))")" in
        "3041${PSS}3034${SHA384_MGF1_48}"|"3046${PSS}3039${SHA384_MGF1_48}a303020101") ;;
        *) return 1 ;;
    esac
    part "$c" "$o" "$((h + l))" > "$1.tbs"
    part "$c" "$((so + sh + 1))" 512 > "$1.sig"
    openssl dgst -sha384 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:48 \
        -verify "$2.pub" -signature "$1.sig" "$1.tbs" > /dev/null 2>&1 || return 1
    same "$(name_of issuer "$c")" "$(name_of subject "$i")"
}
name_of() { openssl x509 -inform DER -in "$2" -noout "-$1" -nameopt RFC2253 2>/dev/null | sed 's/^[a-z]*= *//'; }
# ext <oid>: an extension's contents in the VCEK, as hex.
ext() {
    local o h l
    IFS='|' read -r o h l <<< "$(awk -F'|' -v oid="$1" \
        '$5 == "OBJECT" {on = ($6 == oid)} on && $5 ~ /^OCTET STRING/ {print $1 "|" $3 "|" $4; exit}' "$W/vcek.asn")"
    [ -n "$o" ] && hex "$W/vcek.der" "$((o + h))" "$l"
}
# spl <oid>: an extension that is a whole number from 0 to 255 (02, its
# length, its value, with a 00 before a value of 80 or more).
spl() {
    local v; v="$(ext "$1")" || return 1
    case "$v" in
        0201[0-7]?) echo "$((16#${v:4}))" ;;
        020200[89a-f]?) echo "$((16#${v:6}))" ;;
        *) return 1 ;;
    esac
}
# vcek_reads: the VCEK's key is on P-384, and it names a chip and a TCB.
vcek_reads() {
    grep -q '|OBJECT|secp384r1$' "$W/vcek.asn" \
        && openssl x509 -inform DER -in "$W/vcek.der" -noout -pubkey > "$W/vcek.pub" 2>/dev/null || return 1
    V_CHIP="$(ext 1.3.6.1.4.1.3704.1.4)" || return 1
    case "${#V_CHIP}:$V_CHIP" in 132:0440*) V_CHIP="${V_CHIP:4}" ;; esac
    is_hex "$V_CHIP" 128 || return 1
    local b t s u o=1.3.6.1.4.1.3704.1.3
    b="$(spl $o.1)" && t="$(spl $o.2)" && s="$(spl $o.3)" && u="$(spl $o.8)" || return 1
    V_TCB="$b $t $s $u"
    V_PRODUCT="$(ext 1.3.6.1.4.1.3704.1.2 | unhex | tr -cd '!-~')" || V_PRODUCT=""
}
# der_int: a little-endian number, as hex on stdin, to a DER INTEGER: 02, its
# length, and its bytes big-endian with no spare zeros, except one before a
# first byte of 80 or more.
der_int() {
    local n
    n="$(reversed | sed 's/^\(00\)*//')"
    case "$n" in ''|[89a-f]*) n="00$n" ;; esac
    printf '02%02x%s' "$((${#n} / 2))" "$n"
}
all_zero() { case "$1" in ''|*[!0]*) false ;; esac; }

# readable: a report whose layout is known. Otherwise there is nothing to
# check, which is a failed verification, not a passed one.
readable() {
    local n; n="$(size "$W/report.bin")"
    [ "$n" = 1184 ] || { echo "the report cannot be read: it is $n bytes, not 1184"; return 1; }
    n="$(num "$W/report.bin" 0 4)"
    [ "$n" -ge 2 ] && [ "$n" -le 5 ] || { echo "the report cannot be read: version $n is not 2 to 5"; return 1; }
}
tcb_of() { echo "$(num "$1" 0x180 1) $(num "$1" 0x181 1) $(num "$1" 0x186 1) $(num "$1" 0x187 1)"; }

# verify: report.bin, nonce.bin, vcek.der and SESSION_KEY against the config.
# Sets VERDICT to passed only if every check ran and none failed.
verify() {
    local r="$W/report.bin" vcek=1 chip tcb
    chip="$(hex "$r" 0x1A0 64)"
    tcb="$(tcb_of "$r")"
    echo "checks:"

    # 1. AMD's ARK signs itself and the ASK, and the ASK signs the VCEK: the
    # key of one chip at one TCB, which must be this report's.
    V_CHIP="" V_TCB="" V_PRODUCT=""
    cp "$PINS/ark-milan.der" "$W/ark.der" && cp "$PINS/ask-milan.der" "$W/ask.der" \
        && same "$(sha sha256 < "$W/ark.der")" "$ARK_SHA256" \
        && same "$(sha sha256 < "$W/ask.der")" "$ASK_SHA256" \
        && signed_by "$W/ark" "$W/ark" && signed_by "$W/ask" "$W/ark" \
        || { vcek=0; wrong "AMD's ARK and ASK are not the expected ones"; }
    signed_by "$W/vcek" "$W/ask" || { vcek=0; wrong "the VCEK is not a certificate signed by AMD's ASK"; }
    ! all_zero "$chip" || wrong "chip_id is zero (MaskChipId): the VCEK cannot be looked up"
    if [ "$vcek" = 1 ]; then
        if vcek_reads; then
            same "$V_CHIP" "$chip" || wrong "the VCEK was issued for a different chip_id"
            same "$V_TCB" "$tcb" || wrong "the VCEK was issued for TCB ${V_TCB// /:}, the report has ${tcb// /:}"
            case "$V_PRODUCT" in *Milan*) ;; *) wrong "the VCEK's product is \"$V_PRODUCT\", not Milan" ;; esac
        else
            vcek=0; wrong "the VCEK lacks its P-384 key, chip or TCB"
        fi
    fi
    result 1 "certificate chain VCEK -> ASK -> ARK"

    # 2. The report's signature, under that VCEK: ECDSA P-384 over bytes
    # 0x000 to 0x29F. The report keeps r and s little-endian, each in 72
    # bytes; openssl wants them as DER: SEQUENCE { INTEGER r, INTEGER s }.
    # KEY_INFO: bit 1 MASK_CHIP_KEY, bits 2 to 4 SIGNING_KEY (0 a VCEK).
    local info ri si
    info="$(num "$r" 0x48 4)"
    [ "$((info >> 2 & 7))" = 0 ] || wrong "the report is not signed by a VCEK (SIGNING_KEY = $((info >> 2 & 7)))"
    [ "$((info >> 1 & 1))" = 0 ] || wrong "MASK_CHIP_KEY is set: the report carries no signature"
    all_zero "$(hex "$r" $((0x2A0 + 48)) 24)$(hex "$r" $((0x2E8 + 48)) 24)$(hex "$r" 0x330 $((0x4A0 - 0x330)))" \
        || wrong "the signature field has bytes set that must be zero"
    if [ "$vcek" = 1 ]; then
        ri="$(hex "$r" 0x2A0 48 | der_int)"
        si="$(hex "$r" 0x2E8 48 | der_int)"
        printf '30%02x%s%s' "$(((${#ri} + ${#si}) / 2))" "$ri" "$si" | unhex > "$W/sig.der"
        part "$r" 0 0x2A0 > "$W/signed.bin"
        openssl dgst -sha384 -verify "$W/vcek.pub" -signature "$W/sig.der" "$W/signed.bin" > /dev/null 2>&1 \
            || wrong "the ECDSA P-384 signature does not verify"
    else
        wrong "there is no valid VCEK to check it with"
    fi
    result 2 "report signature"

    # 3. Version 2 to 5 (readable, above) and algorithm 1, ECDSA P-384 with
    # SHA-384.
    readable || wrong "unknown version"
    [ "$(num "$r" 0x34 4)" = 1 ] || wrong "the signature algorithm is not 1 (ECDSA P-384 with SHA-384)"
    result 3 "report version and signature algorithm"

    # 4. REPORT_DATA is SHA-512(this nonce || the host key of THIS session),
    # never the key the VM says it has.
    { cat "$W/nonce.bin"; printf '%s' "$SESSION_KEY" | unhex; } > "$W/bound.bin"
    [ "$(size "$W/bound.bin")" = 83 ] && same "$(hex "$r" 0x50 64)" "$(sha sha512 < "$W/bound.bin")" \
        || wrong "REPORT_DATA is not for this nonce and this session's host key: a stale report, or another machine"
    result 4 "REPORT_DATA binding"

    # 5. The launch measurement is one of the config's.
    local m; m="$(hex "$r" 0x90 48)"
    echo "          reported $m"
    is_hex "$m" 96 && case "$MEASUREMENTS " in *" $m "*) ;; *) false ;; esac \
        || wrong "the measurement is not in the accepted set"
    result 5 "launch measurement"

    # 6. The guest policy, 64 bits: 0-7 and 8-15 the minimum ABI, minor and
    # major; 16 SMT; 17 always one; 18 migration agent; 19 debugging; 21 CXL
    # memory. 20 and 22 to 25 only restrict the VM further. No other bit has
    # a meaning this knows, so none may be set.
    local p abi; p="$(num "$r" 0x08 8)"; abi=$((p & 0xFFFF))
    [ "$((p >> 19 & 1))" = 0 ] || wrong "debugging is allowed: the host can read and change the VM's memory"
    [ "$((p >> 18 & 1))" = 0 ] || wrong "a migration agent is allowed"
    [ "$((p >> 21 & 1))" = 0 ] || wrong "CXL memory is allowed"
    [ "$((p >> 17 & 1))" = 1 ] || wrong "reserved bit 17 is clear: not a valid policy"
    [ "$((p >> 16 & 1))" = 0 ] || [ "$SMT_ALLOWED" = 1 ] || wrong "SMT is allowed, and you gave --no-smt"
    [ "$((p & ~0x3FFFFFF))" = 0 ] || wrong "the policy has bits set that this does not know"
    [ "$abi" -ge "$MIN_ABI" ] \
        || wrong "policy ABI $((abi >> 8)).$((abi & 255)) is below the minimum $((MIN_ABI >> 8)).$((MIN_ABI & 255))"
    result 6 "guest policy"

    # 7. Asked for at VMPL 0, the VM's most privileged level.
    [ "$(num "$r" 0x30 4)" = 0 ] || wrong "the report was requested at VMPL $(num "$r" 0x30 4), not 0"
    result 7 "VMPL"

    # 8. host_data is SHA-256 of your own copy of the server unlock key.
    same "$(hex "$r" 0xC0 32)" "$(printf '%s' "$UNLOCK_KEY" | unhex | sha sha256)" \
        || wrong "host_data is not your server unlock key: this VM was started for a different key"
    result 8 "host_data (server unlock key)"

    # 9. Each of the four TCB levels is at or above min-tcb.
    local have want i
    read -r -a have <<< "$tcb"; read -r -a want <<< "$MIN_TCB"
    for i in 0 1 2 3; do
        [ "${have[i]:-none}" -ge "${want[i]:-none}" ] 2>/dev/null \
            || { wrong "the reported TCB ${tcb// /:} is below the minimum ${MIN_TCB// /:}"; break; }
    done
    result 9 "TCB minimums"

    # 10. The chip is one of yours, if you keep a list.
    local expected=" 1 2 3 4 5 6 7 8 9"
    if [ -n "$CHIPS" ]; then
        expected="$expected 10"
        is_hex "$chip" 128 && case "$CHIPS " in *" $chip "*) ;; *) false ;; esac \
            || wrong "chip_id is not in your list"
        result 10 "chip_id allowlist"
    fi

    if [ "$FAILED" = 0 ] && [ "$RAN" = "$expected" ]; then VERDICT=passed; fi
}

# keep <dir>: the evidence, for --verify or someone else to check later.
keep() {
    local f
    mkdir -p "$1" || die 3 "cannot make $1; $SENT"
    for f in nonce.bin report.bin session-hostkey.pub vcek.der verdict.txt; do
        [ ! -f "$W/$f" ] || cp "$W/$f" "$1/" || die 3 "cannot save $1/$f; $SENT"
    done
    echo "evidence kept in $1"
}

# new_vm: what --provision asks for, as text in the file `request`: five
# lines and an empty one. When it is sent, the account's password follows, on
# a line of its own, and then the disk passphrase.
new_vm() {
    local blocks salt hash rest key   # and `password`, if it is in a file
    case "$HOSTNAME_" in ''|*[!a-z0-9-]*|-*|*-) usage "--hostname: lowercase letters, digits and hyphens" ;; esac
    [ "${#HOSTNAME_}" -le 63 ] || usage "--hostname: 63 characters at most"
    case "$LOGIN_USER" in ''|*[!a-z0-9_-]*|[!a-z_]*) usage "--login-user: lowercase letters, digits, _ and -" ;; esac
    [ "${#LOGIN_USER}" -le 32 ] || usage "--login-user: 32 characters at most"
    IMAGE="${IMAGE:-$C_image}"
    IFS=: read -r blocks salt hash rest <<< "$IMAGE"
    case "$blocks" in ''|*[!0-9]*) false ;; *[1-9]*) [ "${#blocks}" -le 10 ] ;; *) false ;; esac \
        && is_hex "$salt" 64 && is_hex "$hash" 64 && [ "$IMAGE" = "$blocks:$salt:$hash" ] \
        || die 2 "image: expected <blocks>:<salt>:<root hash>, in $CONFIG or with --image"
    [ -n "$LOGIN_KEY$C_identity" ] || usage "--provision needs --login-key"
    LOGIN_KEY="${LOGIN_KEY:-$C_identity.pub}"
    key_file "$LOGIN_KEY" > /dev/null || die 2 "$LOGIN_KEY: expected exactly one ssh-ed25519 public key"
    key="$(grep '[^[:space:]]' "$LOGIN_KEY" | tr '\r' ' ' | awk '{print $1, $2}')"
    printf 'stage0-provision 1\nimage %s\nhostname %s\nuser %s\nlogin-key %s\n\n' \
        "$IMAGE" "$HOSTNAME_" "$LOGIN_USER" "$key" > "$W/request"
    [ -n "$PASSWORD_FILE" ] || return 0
    [ -r "$PASSWORD_FILE" ] && [ ! -d "$PASSWORD_FILE" ] || die 2 "cannot read $PASSWORD_FILE"
    # Its bytes, less the line's ending, as hex first: bash drops zero bytes.
    hash="$(od -An -tx1 -v < "$PASSWORD_FILE" | tr -d ' \n')"
    hash="${hash%0a}"; hash="${hash%0d}"
    password="$(printf '%s' "$hash" | unhex)"
    [ "${#hash}" = "$((${#password} * 2))" ] && password_ok \
        || die 2 "$PASSWORD_FILE: expected a password on one line, 256 bytes at most"
}
# password_ok: what stage 0 takes: one line, and nothing a terminal acts on.
password_ok() { [ -n "$password" ] && [ "${#password}" -le 256 ] && case "$password" in *[[:cntrl:]]*) false ;; esac; }

# ------------------------------------------------------------------ main ---
COMMAND=unlock HOSTNAME_="" LOGIN_USER="" LOGIN_KEY="" IMAGE="" PASSWORD_FILE="" password=""
VERIFY="" CONFIG="" KEY_FILE="" SAVE="" SMT_ALLOWED=1 MIN_ABI=0 CHIPS=""
usage() { die 2 "$1 (the comment at the top of this script lists the options)"; }
while [ $# -gt 0 ]; do
    case "$1" in
        --verify|--min-abi|--chip-id|--key-file|--save|--hostname|--login-user|--login-key|--password-file|--image) [ $# -ge 2 ] && [ -n "$2" ] || usage "$1 needs a value" ;;
    esac
    case "$1" in
        --verify) VERIFY="$2"; shift ;;
        --key-file) KEY_FILE="$2"; shift ;;
        --save) SAVE="$2"; shift ;;
        --provision) COMMAND=provision ;;
        --hostname) HOSTNAME_="$2"; shift ;;
        --login-user) LOGIN_USER="$2"; shift ;;
        --login-key) LOGIN_KEY="$2"; shift ;;
        --password-file) PASSWORD_FILE="$2"; shift ;;
        --image) IMAGE="$2"; shift ;;
        --no-smt) SMT_ALLOWED=0 ;;
        --min-abi)
            case "$2" in *.*) ;; *) usage "--min-abi: MAJOR.MINOR" ;; esac
            major="$(u8 "${2%%.*}")" && minor="$(u8 "${2#*.}")" || usage "--min-abi: MAJOR.MINOR"
            MIN_ABI=$((major * 256 + minor)); shift ;;
        --chip-id)
            is_hex "$2" 128 || usage "--chip-id: 128 hex digits"
            CHIPS="$CHIPS $(printf '%s' "$2" | lower)"; shift ;;
        -*) usage "unknown option $1" ;;
        *) [ -z "$CONFIG" ] || usage "more than one config"; CONFIG="$1" ;;
    esac
    shift
done
[ -n "$CONFIG" ] || usage "no config given"
[ "$COMMAND" = provision ] || [ -z "$HOSTNAME_$LOGIN_USER$LOGIN_KEY$PASSWORD_FILE$IMAGE" ] \
    || usage "--hostname, --login-user, --login-key, --password-file and --image go with --provision"
for t in ssh ssh-keygen openssl curl od dd sed awk fold; do
    command -v "$t" > /dev/null || die 2 "needs $t"
done
[ -r "$PINS/ark-milan.der" ] && [ -r "$PINS/ask-milan.der" ] \
    || die 2 "AMD's certificates are not in $PINS: run this from a copy of the whole repository"
read_config

if [ -n "$VERIFY" ]; then
    for f in nonce.bin report.bin session-hostkey.pub; do
        cp "$VERIFY/$f" "$W/" || die 2 "cannot read $VERIFY/$f"
    done
    if [ -f "$VERIFY/vcek.der" ]; then cp "$VERIFY/vcek.der" "$W/"
    else openssl x509 -in "$VERIFY/vcek.pem" -outform DER -out "$W/vcek.der" || die 2 "no certificate in $VERIFY"; fi
    [ "$(size "$W/nonce.bin")" = 32 ] || die 2 "$VERIFY/nonce.bin is not 32 bytes"
    SESSION_KEY="$(key_file "$W/session-hostkey.pub")" || die 2 "$VERIFY/session-hostkey.pub: not one ssh-ed25519 key"
    if readable; then verify; fi
    [ "$VERDICT" = passed ] || die 1 "VERIFICATION FAILED"
    CLEAN=1
    echo "every check passed"
    exit 0
fi

: > "$W/request"   # for unlock, nothing but the passphrase is sent
[ "$COMMAND" = unlock ] || new_vm
if [ -n "$KEY_FILE" ]; then
    [ -r "$KEY_FILE" ] && { [ ! -f "$KEY_FILE" ] || [ -s "$KEY_FILE" ]; } || die 2 "$KEY_FILE: not readable, or empty"
fi
PORT="${C_port:-2222}"
DEST="${C_user:-root}@$C_host"

# A solo server: no certificate, and your SSH key is the server unlock key.
# Sign one for yourself through the SSH agent, good for five minutes.
if [ -z "$C_certificate" ] && [ -n "$C_identity" ] && [ -f "$C_identity.pub" ] \
    && same "$(key_file "$C_identity.pub")" "$UNLOCK_KEY"; then
    cp "$C_unlock_key" "$W/solo.pub"
    ssh-keygen -q -U -s "$W/solo.pub" -I unlock-by-hand -n unlock -O clear -V -1m:+5m "$W/solo.pub" \
        || die 3 "could not sign a certificate through your SSH agent (ssh-add $C_identity); $SENT"
    C_certificate="$W/solo-cert.pub"
fi

SSH=(ssh -o BatchMode=yes -o ControlPath="$W/c" -o UserKnownHostsFile="$W/known_hosts"
     -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 -o HashKnownHosts=no
     -o UpdateHostKeys=no -o CheckHostIP=no -o ConnectTimeout=20 -o ServerAliveInterval=10
     -o RequestTTY=no -o ForwardAgent=no -o ClearAllForwardings=yes -o LogLevel=ERROR -p "$PORT")
[ -z "$C_identity" ] || SSH+=(-i "$C_identity" -o IdentitiesOnly=yes)
[ -z "$C_certificate" ] || SSH+=(-o CertificateFile="$C_certificate")
[ -z "$C_jump" ] || SSH+=(-J "$C_jump")

# ONE connection: a master that accepts the host key stage 0 made at this
# boot and writes it down. Every request then rides it, and if one did not,
# a new connection would have to show the same key.
echo "connecting to $DEST:$PORT"
"${SSH[@]}" -o ControlMaster=yes -o StrictHostKeyChecking=accept-new -N -f "$DEST" < /dev/null > /dev/null \
    || die 3 "could not connect; $SENT"
CONNECTED=1
ask() {  # ask <request...>: one request on that connection
    "${SSH[@]}" -O check "$DEST" 2> /dev/null || return 1
    "${SSH[@]}" -o ControlMaster=no -o StrictHostKeyChecking=yes -T "$DEST" "$@"
}
recorded="$C_host"; [ "$PORT" = 22 ] || recorded="[$C_host]:$PORT"
awk -v h="$recorded" '{n = split($1, a, ","); for (i = 1; i <= n; i++) if (a[i] == h) {print $2, $3; break}}' \
    "$W/known_hosts" > "$W/session-hostkey.pub"
SESSION_KEY="$(key_file "$W/session-hostkey.pub")" \
    || die 3 "the connection did not record exactly one ssh-ed25519 host key; $SENT"
echo "this session's host key: $(ssh-keygen -lf "$W/session-hostkey.pub" | awk '{print $2}')"

# attest: 32 random bytes, sent as 64 hex digits. The reply is exactly three
# lines: stage0-attest 1, host-key <type> <base64>, report <hex>.
openssl rand 32 > "$W/nonce.bin"
[ "$(size "$W/nonce.bin")" = 32 ] || die 3 "could not make a nonce; $SENT"
ask attest "$(hex "$W/nonce.bin" 0 32)" < /dev/null > "$W/reply" || die 3 "attest failed; $SENT"
awk '{sub(/\r$/, "")} NR == 1 && $0 == "stage0-attest 1" {ok++} NR == 2 && /^host-key / {ok++}
     NR == 3 && /^report [0-9a-fA-F]*$/ && length($0) % 2 == 1 {ok++; print substr($0, 8) > out}
     END {exit !(ok == 3 && NR == 3)}' out="$W/report.hex" "$W/reply" \
    || die 3 "attest: the reply is not in the stage 0 format; $SENT"
unhex < "$W/report.hex" > "$W/report.bin"
[ "$(sed -n 's/^host-key //p' "$W/reply" | key_hex)" = "$SESSION_KEY" ] \
    || echo "WARNING: the VM says it has a different host key from the one this session is talking to"

stop() {  # the verdict is no: keep the evidence, send nothing
    keep "${SAVE:-./unlock-by-hand-evidence-$(date +%Y%m%d-%H%M%S)}"
    die 1 "VERIFICATION FAILED. The disk passphrase was not sent."
}
readable || stop

# The VCEK, from AMD, by chip and TCB.
if [ -n "${UNLOCK_BY_HAND_VCEK:-}" ]; then
    cp "$UNLOCK_BY_HAND_VCEK" "$W/vcek.der" || die 2 "cannot read $UNLOCK_BY_HAND_VCEK"
else
    read -r bl tee snp ucode <<< "$(tcb_of "$W/report.bin")"
    url="https://kdsintf.amd.com/vcek/v1/Milan/$(hex "$W/report.bin" 0x1A0 64)"
    url="$url$(printf '?blSPL=%02d&teeSPL=%02d&snpSPL=%02d&ucodeSPL=%02d' "$bl" "$tee" "$snp" "$ucode")"
    echo "VCEK from $url"
    curl -sSf --proto =https --max-time 30 -o "$W/vcek.der" "$url" \
        || die 3 "could not fetch the VCEK; $SENT
  AMD refuses requests too close together (error 429): wait a minute and try
  again. vcek.der in any evidence kept from this VM can be used instead:
  UNLOCK_BY_HAND_VCEK=<file>"
fi

verify > "$W/verdict.txt"
cat "$W/verdict.txt"
[ "$VERDICT" = passed ] || stop
[ -z "$SAVE" ] || keep "$SAVE"

# Every check passed. The passphrase goes as its bytes, with no newline, on
# the SAME connection, after the request if there is one. printf is part of
# bash, so it is in no process list.
read_pass() {  # read_pass <prompt>: sets pass
    IFS= read -r -s -p "$1" pass < /dev/tty || die 2 "no terminal to ask on (--key-file, --password-file)"
    echo; pass="${pass%$'\r'}"
    [ -n "$pass" ] || die 2 "nothing entered"
}
choose() {  # choose <prompt>: sets pass, typed twice
    local first
    while :; do
        read_pass "$1"; first="$pass"
        read_pass "The same again: "
        [ "$first" != "$pass" ] || return 0
        echo "They differ. Try again."
    done
}
if [ "$COMMAND" = unlock ]; then
    echo "every check passed; next, your disk passphrase"
    [ -n "$KEY_FILE" ] || read_pass "Disk passphrase: "
else
    echo "every check passed; this is what will be sent to your VM, on this connection:"
    sed -n 's/^./  &/p' "$W/request"
    echo "  then your account's password, which sudo will ask for, and your disk passphrase,"
    echo "  which you type each time the VM starts. Nothing is sent until you have typed both."
    while [ -z "$password" ]; do
        choose "Choose a password for $LOGIN_USER: "; password="$pass"; pass=""
        password_ok || { password=""; echo "256 bytes at most, and no tabs or other control characters. Try again."; }
    done
    [ -n "$KEY_FILE" ] || choose "Choose a disk passphrase: "
    echo "sending it; making the disk and starting from it takes a minute or two"
fi
# secrets: the password's line, if there is one, then the passphrase.
secrets() {
    [ "$COMMAND" = unlock ] || printf '%s\n' "$password"
    if [ -n "$KEY_FILE" ]; then cat "$KEY_FILE"; else printf '%s' "$pass"; fi
}
SENT="the disk passphrase may have been sent"
ok=0
{ cat "$W/request"; secrets; } | ask "$COMMAND" > "$W/unlocked" || ok=1
pass="" password=""
[ "$ok" = 0 ] && awk -v first="stage0-$COMMAND 1" \
    'NR == 1 && $0 == first {a = 1} NR == 2 && /^unlocked / {b = 1; print "VM: " $0}
    END {exit !(a && b)}' "$W/unlocked" || die 4 "the VM did not unlock"
if [ "$COMMAND" = provision ]; then
    # The key the new VM's own SSH server will have, told on this connection.
    sed -n '3s/^login-host-key //p' "$W/unlocked" > "$W/login.pub"
    key_file "$W/login.pub" > /dev/null \
        || die 4 "its disk was made, but it did not say what its login host key is"
    echo "your VM's login host key: $(ssh-keygen -lf "$W/login.pub" | awk '{print $2}')"
    echo "for ~/.ssh/known_hosts, so that your first login checks it:"
    echo "$C_host $(cat "$W/login.pub")"
fi
CLEAN=1
