#!/bin/bash
# verify_release_keypair.sh — Ceremony self-proof for a DCENT_OS Ed25519 release
# keypair.
#
# It does NOT generate keys (that is generate_release_keypair.sh). It PROVES an
# already-generated pair is internally consistent and usable, and emits the exact
# 32-byte public-key HEX to bake into the firmware (the release_ed25519.pub /
# DEFAULT_*_PUBKEY_HEX form the OTA verifier compares against — e.g. the beta's
# 26985575eae77d56c490ceeb9054af012eab5ae59119cd20eaa70dd7e722df83).
#
# Purpose: reduce the production key ceremony to two commands the operator runs in
# an air-gapped environment —
#     ./generate_release_keypair.sh ./release-keys
#     ./verify_release_keypair.sh ./release-keys/dcent-release-ed25519.pem \
#                                 ./release-keys/dcent-release-ed25519.pub.pem
# — the first mints the key, the second proves it round-trips (sign, verify, and
# REJECT a tampered payload) and prints the firmware hex to copy. A key that does
# not round-trip, or a hex mis-extracted from the PEM, would otherwise ship a
# firmware that cannot verify its own OTA updates (a bricked update path).
#
# POSIX-ish bash; needs only openssl + od (no xxd dependency).

set -euo pipefail

PRIV="${1:?usage: verify_release_keypair.sh <priv.pem> <pub.pem> [expected_firmware_hex]}"
PUB="${2:?usage: verify_release_keypair.sh <priv.pem> <pub.pem> [expected_firmware_hex]}"
# Optional: the 32-byte (64 hex) public key BAKED into the firmware
# (release_ed25519.pub / *_PUBKEY_HEX). If given, the ceremony additionally
# proves the keypair MATCHES the shipped firmware — a mismatch means the firmware
# cannot verify OTA updates signed with this key.
EXPECT_HEX="${3:-}"
# A2 (round-5 v2 revision): the optional full registry try-list
# (current[,previous]) for the three-site agreement proof. Every listed
# key must parse as 64 lowercase hex; the CURRENT (first) entry must equal
# the keypair hex — the OTA-PUBLISH-DESIGN-V2 §2 law.
EXPECT_TRY_LIST="${4:-}"

command -v openssl >/dev/null 2>&1 || { echo "openssl is required" >&2; exit 2; }
command -v od >/dev/null 2>&1 || { echo "od is required" >&2; exit 2; }

fail() { echo "CEREMONY FAIL: $*" >&2; exit 1; }

# Windows long-path plumbing (2026-09-01, Lane H): openssl on this host is a
# native Win32 build that cannot open (or even stat) paths longer than
# MAX_PATH-1 = 259 chars. Release signing-authority stage paths are
# descriptor-derived (two 64-hex components) and routinely exceed 300 chars,
# which made the ceremony fail with a misleading "does not parse as a key".
# When running under MSYS/Git-Bash AND the Windows form of a key path is too
# long, transparently hand openssl the volume's 8.3 short-name form of the
# SAME file (cygpath -d). This is pure path plumbing: the file, its bytes,
# and every check below are unchanged. On non-MSYS hosts (WSL/Linux) or when
# the path is already short, the value passes through untouched.
MAX_PATH_SAFE=250
native_readable_keypath() {
    local value="$1"
    command -v cygpath >/dev/null 2>&1 || { printf '%s\n' "$value"; return 0; }
    # MSYS OpenSSL uses the long-path-capable POSIX layer. Its selected file
    # still goes through all key-format, pair, signature and pin checks below.
    case "$(openssl version -p 2>/dev/null)" in
        'platform: Msys-'*) printf '%s\n' "$value"; return 0 ;;
    esac
    # cygpath -d rejects relative paths, and a long RELATIVE path resolves to
    # the same over-length absolute form for the native tool, so absolutize
    # before measuring.
    case "$value" in
        /*|[A-Za-z]:*) ;;
        *) value="$PWD/$value" ;;
    esac
    local win_form
    win_form="$(cygpath -w "$value" 2>/dev/null)" || { printf '%s\n' "$value"; return 0; }
    if [ "${#win_form}" -le "$MAX_PATH_SAFE" ]; then
        printf '%s\n' "$value"
        return 0
    fi
    local short_posix
    short_posix="$(cygpath -u "$(cygpath -d "$value" 2>/dev/null)" 2>/dev/null)" \
        || { printf '%s\n' "$value"; return 0; }
    local short_win
    short_win="$(cygpath -w "$short_posix" 2>/dev/null)" || short_win=""
    if [ -z "$short_win" ] || [ "$short_win" = "$win_form" ] || [ "${#short_win}" -gt "$MAX_PATH_SAFE" ]; then
        # 8.3 names unavailable or still too long (short-name generation
        # disabled on the volume): fail loudly instead of letting openssl
        # report a false parse failure on an existing key file.
        fail "key path exceeds the native openable length and no 8.3 short form is available (enable short names on the volume or move the capsule root shallower): $value"
    fi
    [ -f "$short_posix" ] || fail "8.3 short form of the key path does not resolve to the same file: $value"
    printf '%s\n' "$short_posix"
}
PRIV="$(native_readable_keypath "$PRIV")"
PUB="$(native_readable_keypath "$PUB")"

# Canonical Ed25519 SubjectPublicKeyInfo DER is exactly the 12-byte algorithm/
# BIT STRING prefix below plus 32 raw public-key bytes. Checking the complete
# shape is essential: taking the last 32 bytes accepts RSA/ECDSA keys and can
# print a dangerously false firmware pin.
public_der_hex() {
    openssl pkey -pubin -in "$1" -outform DER 2>/dev/null \
        | od -An -v -tx1 | tr -d ' \n'
}
ED25519_SPKI_PREFIX=302a300506032b6570032100

[ -f "$PRIV" ] || fail "private key file not found: $PRIV"
[ -f "$PUB" ] || fail "public key file not found: $PUB"

# 1. Both parse as keys.
openssl pkey -in "$PRIV" -noout 2>/dev/null || fail "private key does not parse as a key"
openssl pkey -pubin -in "$PUB" -noout 2>/dev/null || fail "public key does not parse as a key"

# 2. The supplied public key MATCHES the private key (derive pub from priv, compare
#    the raw 32 bytes). Catches a mismatched pair before it ships.
DERIVED_DER=$(openssl pkey -in "$PRIV" -pubout 2>/dev/null \
    | openssl pkey -pubin -outform DER 2>/dev/null | od -An -v -tx1 | tr -d ' \n')
GIVEN_DER=$(public_der_hex "$PUB")
[ "${#DERIVED_DER}" -eq 88 ] || fail "private key is not Ed25519"
[ "${#GIVEN_DER}" -eq 88 ] || fail "public key is not Ed25519"
case "$DERIVED_DER" in
    "$ED25519_SPKI_PREFIX"*) ;;
    *) fail "private key is not Ed25519" ;;
esac
case "$GIVEN_DER" in
    "$ED25519_SPKI_PREFIX"*) ;;
    *) fail "public key is not Ed25519" ;;
esac
DERIVED=${DERIVED_DER#"$ED25519_SPKI_PREFIX"}
GIVEN=${GIVEN_DER#"$ED25519_SPKI_PREFIX"}
[ "$DERIVED" = "$GIVEN" ] || fail "public key does NOT match the private key"

# 3. Exactly 32 bytes (64 hex chars) — the firmware-baked form.
[ "${#GIVEN}" -eq 64 ] || fail "public key hex is ${#GIVEN} chars, expected 64 (32 bytes)"

# 4. End-to-end round-trip: sign a payload, verify it, and confirm a TAMPERED
#    payload is REJECTED (proves the signature is actually being checked, not just
#    that signing produced bytes).
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
printf 'dcentos-release-ceremony-selftest' > "$TMP/msg.bin"
openssl pkeyutl -sign -inkey "$PRIV" -rawin -in "$TMP/msg.bin" -out "$TMP/sig.bin" 2>/dev/null \
    || fail "signing the self-test payload failed"
openssl pkeyutl -verify -pubin -inkey "$PUB" -rawin -in "$TMP/msg.bin" -sigfile "$TMP/sig.bin" >/dev/null 2>&1 \
    || fail "a VALID signature did not verify against the public key"
printf 'dcentos-release-ceremony-selftesX' > "$TMP/tampered.bin"
if openssl pkeyutl -verify -pubin -inkey "$PUB" -rawin -in "$TMP/tampered.bin" -sigfile "$TMP/sig.bin" >/dev/null 2>&1; then
    fail "a TAMPERED payload VERIFIED — the signature is not being checked"
fi

# Optional: prove the keypair matches the hex ALREADY baked into a firmware build.
if [ -n "$EXPECT_TRY_LIST" ]; then
    # Every try-list entry must be exactly 64 lowercase hex chars; the
    # list is bounded at 2; the FIRST entry (current) must be the keypair.
    _list_count=$(printf '%s' "$EXPECT_TRY_LIST" | tr ',' '\n' | wc -l | tr -d ' ')
    [ "$_list_count" -le 2 ] || fail "try list is bounded at 2 keys (found $_list_count)"
    _first=1
    for _entry in $(printf '%s' "$EXPECT_TRY_LIST" | tr ',' ' '); do
        printf '%s' "$_entry" | grep -Eq '^[0-9a-f]{64}$' \
            || fail "try-list entry is not 64 lowercase hex chars: $_entry"
        if [ "$_first" = 1 ] && [ "$_entry" != "$GIVEN" ]; then
            fail "try-list CURRENT key ($_entry) does not match the keypair hex ($GIVEN) — the firmware would reject updates signed by this key"
        fi
        _first=0
    done
    echo "CEREMONY PASS: three-site key agreement — the keypair is the registry's"
    echo "               CURRENT key and every try-list entry parses:"
    echo "  $EXPECT_TRY_LIST"
fi
if [ -n "$EXPECT_HEX" ]; then
    _exp=$(printf '%s' "$EXPECT_HEX" | tr 'A-Z' 'a-z' | tr -d ' \n')
    if [ "$_exp" != "$GIVEN" ]; then
        fail "keypair public hex ($GIVEN) does NOT match the expected firmware-baked hex ($_exp) — this key cannot verify OTA updates on that firmware"
    fi
    echo "CEREMONY PASS: keypair matches, round-trips (sign + verify), rejects a tampered payload,"
    echo "               AND matches the firmware-baked public-key hex:"
    echo "  $GIVEN"
    exit 0
fi

echo "CEREMONY PASS: keypair matches, round-trips (sign + verify), and rejects a tampered payload."
echo "Firmware public-key hex (bake into release_ed25519.pub / *_PUBKEY_HEX):"
echo "  $GIVEN"
