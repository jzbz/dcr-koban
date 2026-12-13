#!/bin/sh
# Sign, notarize and staple the macOS bundle on the machine that holds the key.
#
#   ./packaging/macos-sign.sh dcr-koban-v0.1.0-macos-universal-unsigned.zip
#
# Takes the unsigned zip CI produced (or an unpacked Decred Koban.app) and
# writes a signed, notarized, stapled zip beside it — dcr-koban-v0.1.0-macos-universal.zip
# — verified with stapler, codesign, and spctl.
#
# One-time setup on the signing Mac: run with --setup.
set -eu

PROFILE="${KOBAN_NOTARY_PROFILE:-koban-notary}"

die() { printf '\nerror: %s\n' "$*" >&2; exit 1; }
step() { printf '\n== %s\n' "$*"; }

run() {
    _out=$("$@" 2>&1); _rc=$?
    [ -n "$_out" ] && printf '%s\n' "$_out" | sed 's/^/  /'
    return $_rc
}

if [ "${1:-}" = "--setup" ]; then
    cat <<'SETUP'
One-time setup on the signing Mac
---------------------------------

1. Developer ID Application certificate in the login keychain:

       security find-identity -v -p codesigning

   Must show "Developer ID Application: <name> (<TEAMID>)".

2. App Store Connect API key stored as a notarytool profile:

       xcrun notarytool store-credentials koban-notary \
         --key ~/path/to/AuthKey_XXXXXXXXXX.p8 \
         --key-id XXXXXXXXXX \
         --issuer aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
SETUP
    exit 0
fi

INPUT="${1:-}"
[ -n "$INPUT" ] || die "usage: $0 <unsigned .zip | Decred Koban.app>   (or --setup)"
[ -e "$INPUT" ] || die "no such file: $INPUT"

command -v xcrun >/dev/null 2>&1 || die "xcrun not found — this must run on macOS with the command line tools installed"

step "Preflight"

IDENTITY="${KOBAN_SIGN_IDENTITY:-}"
if [ -z "$IDENTITY" ]; then
    IDENTITY=$(security find-identity -v -p codesigning 2>/dev/null \
        | sed -n 's/.*"\(Developer ID Application: [^"]*\)".*/\1/p' | head -1)
fi
[ -n "$IDENTITY" ] || die "no 'Developer ID Application' identity in the keychain. Run '$0 --setup'."

case "$IDENTITY" in
    "Developer ID Application: "*) ;;
    *) die "'$IDENTITY' is not a Developer ID Application certificate." ;;
esac
echo "  identity:  $IDENTITY"

if ! security show-keychain-info 2>&1 | grep -qi "no-timeout\|timeout"; then
    die "the login keychain is locked. Run 'security unlock-keychain' and retry."
fi
echo "  keychain:  unlocked"

xcrun notarytool history --keychain-profile "$PROFILE" >/dev/null 2>&1 \
    || die "notarytool profile '$PROFILE' is missing or rejected. Run '$0 --setup' or set KOBAN_NOTARY_PROFILE."
echo "  notary:    profile '$PROFILE' authenticates"

WORK=$(mktemp -d) || die "could not create a working directory"
trap 'rm -rf "$WORK"' EXIT

case "$INPUT" in
    *.zip)
        step "Unpacking $INPUT"
        ditto -x -k "$INPUT" "$WORK" || die "could not unpack $INPUT"
        APP=$(find "$WORK" -maxdepth 1 -name '*.app' | head -1)
        [ -n "$APP" ] || die "no .app inside $INPUT"
        OUTDIR=$(cd "$(dirname "$INPUT")" && pwd)
        BASE=$(basename "$INPUT" .zip)
        case "$BASE" in
            *-unsigned) ;;
            *) die "$INPUT has no -unsigned suffix, so the signed zip would replace it" ;;
        esac
        ;;
    *.app)
        APP="$WORK/$(basename "$INPUT")"
        cp -R "$INPUT" "$APP" || die "could not copy $INPUT"
        OUTDIR=$(cd "$(dirname "$INPUT")" && pwd)
        BASE=$(basename "$INPUT" .app)
        ;;
    *) die "expected a .zip or a .app, got: $INPUT" ;;
esac
echo "  bundle:    $(basename "$APP")"
echo "  arches:    $(lipo -archs "$APP/Contents/MacOS/dcr-koban" 2>/dev/null || echo '?')"

xattr -cr "$APP"

step "Signing"
if [ -f "$APP/Contents/MacOS/dcroxide" ]; then
    echo "  dcroxide:  $(lipo -archs "$APP/Contents/MacOS/dcroxide" 2>/dev/null || echo '?')"
    run codesign --sign "$IDENTITY" \
                 --force --timestamp --options runtime \
                 --verbose "$APP/Contents/MacOS/dcroxide" \
        || die "codesign failed on nested dcroxide binary"
fi
run codesign --sign "$IDENTITY" \
             --force --timestamp --options runtime \
             --verbose "$APP" \
    || die "codesign failed"

run codesign --verify --deep --strict --verbose=2 "$APP" \
    || die "the signature did not verify immediately after signing"

step "Notarizing (this usually takes a few minutes)"
SUBMIT="$WORK/submit.zip"
ditto -c -k --keepParent "$APP" "$SUBMIT"

set +e
OUT=$(xcrun notarytool submit "$SUBMIT" --keychain-profile "$PROFILE" --wait 2>&1)
RC=$?
set -e
echo "$OUT" | sed 's/^/  /'

ID=$(echo "$OUT" | sed -n 's/.*id: \([0-9a-f-][0-9a-f-]*\).*/\1/p' | head -1)
if [ $RC -ne 0 ] || ! echo "$OUT" | grep -q "status: Accepted"; then
    if [ -n "$ID" ]; then
        step "Notarization log for $ID"
        xcrun notarytool log "$ID" --keychain-profile "$PROFILE" 2>&1 | sed 's/^/  /'
    fi
    die "notarization did not return Accepted — see the log above"
fi

step "Stapling the ticket into the bundle"
run xcrun stapler staple "$APP" || die "stapling failed"

step "Re-packing"
FINAL="$OUTDIR/${BASE%-unsigned}.zip"
PACKED="$WORK/final.zip"
ditto -c -k --keepParent "$APP" "$PACKED"

step "Verifying"
echo "  --- stapler validate ---"
run xcrun stapler validate "$APP" || die "the ticket is not in the bundle"
echo "  --- codesign ---"
run codesign --verify --deep --strict --verbose=2 "$APP" || die "the seal does not verify"
echo "  --- spctl ---"
spctl -a -vvv -t exec "$APP" 2>&1 | sed 's/^/    /'

if ! spctl -a -t exec "$APP" >/dev/null 2>&1; then
    die "Gatekeeper still rejects the bundle"
fi

mv -f "$PACKED" "$FINAL"

printf '\ndone: %s\n' "$FINAL"
printf '  shasum: %s\n' "$(shasum -a 256 "$FINAL" | awk '{print $1}')"
