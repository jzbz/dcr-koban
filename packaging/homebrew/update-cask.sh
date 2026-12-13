#!/bin/sh
# Write the Homebrew cask for a published release, verifying SHA256SUMS.asc first.
#
#   ./packaging/homebrew/update-cask.sh v0.1.0 ../homebrew-tap/Casks/dcr-koban.rb
set -eu

FPR=252B901C88853CF9F9392559249738C8641C3359

TAG="${1:-}"
OUT="${2:-}"
[ -n "$TAG" ] && [ -n "$OUT" ] || {
    echo "usage: $0 <tag> <cask>   e.g. $0 v0.1.0 ../homebrew-tap/Casks/dcr-koban.rb" >&2
    exit 1
}
case "$TAG" in v*) ;; *) echo "error: tag should start with v, got '$TAG'" >&2; exit 1 ;; esac
VERSION="${TAG#v}"
case "$VERSION" in
    ''|*[!0-9.]*|.*|*.|*..*) echo "error: version should be X.Y.Z, got '$VERSION'" >&2; exit 1 ;;
esac
OUT_DIR=$(dirname "$OUT")
[ -d "$OUT_DIR" ] || { echo "error: no directory $OUT_DIR to write the cask into" >&2; exit 1; }
command -v gpg >/dev/null 2>&1 || { echo "error: gpg is needed to check the signature on SHA256SUMS" >&2; exit 1; }

NAME="dcr-koban-$TAG-macos-universal.zip"
BASE="https://github.com/jzbz/dcr-koban/releases/download/$TAG"

WORK=$(mktemp -d)
NEW=""
cleanup() {
    rm -rf "$WORK"
    [ -z "$NEW" ] || rm -f "$NEW"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

fetch() {
    echo "fetching $BASE/$1" >&2
    if ! curl -sSLf --max-time "$2" -o "$WORK/$1" "$BASE/$1"; then
        echo "error: could not download $BASE/$1" >&2
        exit 1
    fi
}
fetch "$NAME" 300
fetch SHA256SUMS 60
fetch SHA256SUMS.asc 60

if command -v sha256sum >/dev/null 2>&1; then
    SUM=$(sha256sum "$WORK/$NAME" | awk '{print $1}')
else
    SUM=$(shasum -a 256 "$WORK/$NAME" | awk '{print $1}')
fi
echo "  sha256 $SUM" >&2

if ! gpg --batch --no-auto-key-retrieve --status-fd 1 \
        --verify "$WORK/SHA256SUMS.asc" "$WORK/SHA256SUMS" \
        >"$WORK/status" 2>"$WORK/gpg.err"; then
    echo "error: SHA256SUMS.asc does not verify against SHA256SUMS" >&2
    sed 's/^/  /' "$WORK/gpg.err" >&2
    exit 1
fi
if ! awk -v fpr="$FPR" '
        $1 != "[GNUPG:]" { next }
        $2 ~ /^(GOODSIG|BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG)$/ { results++ }
        $2 ~ /^(BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG)$/ { refused = 1 }
        $2 == "GOODSIG" { goods++; keyid = toupper($3) }
        $2 == "VALIDSIG" {
            valids++
            signer = toupper($3)
            primary = toupper((NF >= 12) ? $12 : $3)
        }
        END {
            if (refused || results != 1 || goods != 1 || valids != 1) exit 1
            if (primary != fpr) exit 1
            n = length(keyid)
            if (n < 16 || substr(signer, length(signer) - n + 1) != keyid) exit 1
            exit 0
        }' "$WORK/status"; then
    echo "error: SHA256SUMS.asc is not exactly one good signature by $FPR" >&2
    exit 1
fi
echo "  SHA256SUMS signed by $FPR" >&2

WANT=$(awk -v n="$NAME" '$2 == n || $2 == "*" n {print $1}' "$WORK/SHA256SUMS")
LINES=$(printf '%s' "$WANT" | grep -c . || true)
if [ "$LINES" -ne 1 ]; then
    echo "error: SHA256SUMS has $LINES lines for $NAME, expected exactly one" >&2
    exit 1
fi
if [ "$WANT" != "$SUM" ]; then
    echo "error: hash does not match SHA256SUMS for $NAME" >&2
    exit 1
fi

NEW=$(mktemp "$OUT_DIR/.$(basename "$OUT").XXXXXX")
sed -e "s/^  version \".*\"$/  version \"$VERSION\"/" \
    -e "s/^  sha256 \".*\"$/  sha256 \"$SUM\"/" \
    "$(dirname "$0")/dcr-koban.rb" >"$NEW"

if ! grep -Fqx "  version \"$VERSION\"" "$NEW" || ! grep -Fqx "  sha256 \"$SUM\"" "$NEW"; then
    echo "error: the template's version or sha256 line was not rewritten" >&2
    exit 1
fi

chmod 644 "$NEW"
mv -f "$NEW" "$OUT"
NEW=""
echo "wrote $OUT" >&2
