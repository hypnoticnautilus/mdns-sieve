#!/usr/bin/env bash
set -euo pipefail

REPO="${1:?Usage: $0 <owner/repo> <tag> <files_dir>}"
TAG="${2:?}"
FILES_DIR="${3:?}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TEMPLATE="${SCRIPT_DIR}/install.sh.in"
OUT_SCRIPT="${FILES_DIR}/install.sh"

# Derive <version> from mdns-sieve-<version>.x86_64.apk (or aarch64)
VERSION=""
for f in "${FILES_DIR}"/mdns-sieve-*.x86_64.apk "${FILES_DIR}"/mdns-sieve-*.aarch64.apk; do
    base="$(basename "$f")"
    case "$base" in
        mdns-sieve-openrc-*) continue ;;
        mdns-sieve-*.x86_64.apk)
            VERSION="${base#mdns-sieve-}"
            VERSION="${VERSION%.x86_64.apk}"
            break
            ;;
        mdns-sieve-*.aarch64.apk)
            VERSION="${base#mdns-sieve-}"
            VERSION="${VERSION%.aarch64.apk}"
            break
            ;;
    esac
done

if [ -z "$VERSION" ]; then
    echo "Error: Could not determine package version from ${FILES_DIR}" >&2
    exit 1
fi

KEY_FILE=""
for f in "${FILES_DIR}"/*.rsa.pub; do
    if [ -f "$f" ]; then
        KEY_FILE="$(basename "$f")"
        break
    fi
done

if [ -z "$KEY_FILE" ]; then
    echo "Error: Could not find *.rsa.pub in ${FILES_DIR}" >&2
    exit 1
fi

sed -e "s|__REPO__|${REPO}|g" \
    -e "s|__TAG__|${TAG}|g" \
    -e "s|__VERSION__|${VERSION}|g" \
    -e "s|__KEY_FILE__|${KEY_FILE}|g" \
    "$TEMPLATE" > "$OUT_SCRIPT"
chmod 755 "$OUT_SCRIPT"
echo "Generated ${OUT_SCRIPT} (tag=${TAG}, version=${VERSION}, key=${KEY_FILE})"
