#!/bin/sh
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OUTPUT_DIR="$(pwd)"
ARCH=""
KEY_FILE=""

usage() {
    echo "Usage: $0 [-a arch] [-o outdir] [-k privkey] <path-to-binary>"
    exit 1
}

while getopts "a:o:k:h" opt; do
    case "$opt" in
        a) ARCH="$OPTARG" ;;
        o) OUTPUT_DIR="$OPTARG" ;;
        k) KEY_FILE="$OPTARG" ;;
        h)
            echo "Usage: $0 [-a arch] [-o outdir] [-k privkey] <path-to-binary>"
            exit 0
            ;;
        *) usage ;;
    esac
done
shift $((OPTIND - 1))

BINARY="$1"

if [ -z "$BINARY" ] || [ ! -f "$BINARY" ]; then
    echo "Error: Binary not found at '${BINARY}'" >&2
    usage
fi

# Install required build tools (openssl for key handling, file for arch detection)
apk add --no-cache openssl file

# Detect architecture from binary if not provided via -a
if [ -z "$ARCH" ]; then
    INFO=$(file -b "$BINARY" 2>/dev/null || true)
    case "$INFO" in
        *aarch64*|*AArch64*|*ARM\ aarch64*)
            ARCH="aarch64" ;;
        *x86-64*|*x86_64*)
            ARCH="x86_64" ;;
        *)
            echo "Error: Could not auto-detect supported OpenWrt architecture from binary info: '$INFO'" >&2
            exit 1
            ;;
    esac
fi

case "$ARCH" in
    arm64|aarch64)
        ARCH="aarch64" ;;
    amd64|x86_64)
        ARCH="x86_64" ;;
    *)
        echo "Error: Unsupported OpenWrt architecture '${ARCH}'. Supported: aarch64, x86_64." >&2
        exit 1
        ;;
esac

# Resolve pkgver and pkgrel from environment or git describe (v* tags)
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
PKGVER="${MDNS_SIEVE_PKGVER:-}"
PKGREL="${MDNS_SIEVE_PKGREL:-}"
if [ -z "$PKGVER" ] || [ -z "$PKGREL" ]; then
    if GIT_DESC="$(git -C "$PROJECT_DIR" describe --tags --match 'v*' --long 2>/dev/null)"; then
        DESC_PREFIX="${GIT_DESC%-*}"
        GIT_REL="${DESC_PREFIX##*-}"
        GIT_TAG="${DESC_PREFIX%-*}"
        PKGVER="${PKGVER:-${GIT_TAG#v}}"
        PKGREL="${PKGREL:-$GIT_REL}"
    else
        PKGVER="${PKGVER:-0.0.0}"
        PKGREL="${PKGREL:-$(git -C "$PROJECT_DIR" rev-list --count HEAD 2>/dev/null || echo "0")}"
    fi
fi

echo "Packaging mdns-sieve ${PKGVER}-r${PKGREL} for OpenWrt (APKv3, arch:noarch, binary:${ARCH})"
echo "Output directory: $OUTPUT_DIR"

mkdir -p "$OUTPUT_DIR"

# Stage filesystem layout with root:root ownership and explicit permissions
STAGE_DIR="/tmp/openwrt-pkg"
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/usr/bin" \
    "$STAGE_DIR/etc/init.d" \
    "$STAGE_DIR/etc/mdns-sieve" \
    "$STAGE_DIR/lib/upgrade/keep.d" \
    "$STAGE_DIR/etc/capabilities"

install -o root -g root -m 755 "$BINARY" "$STAGE_DIR/usr/bin/mdns-sieve"
install -o root -g root -m 755 "$SCRIPT_DIR/mdns-sieve.initd" "$STAGE_DIR/etc/init.d/mdns-sieve"
install -o root -g root -m 644 "$SCRIPT_DIR/default-config.yaml" "$STAGE_DIR/etc/mdns-sieve/config.yaml"
install -o root -g root -m 644 "$SCRIPT_DIR/mdns-sieve.keep" "$STAGE_DIR/lib/upgrade/keep.d/mdns-sieve"
install -o root -g root -m 644 "$SCRIPT_DIR/mdns-sieve.capabilities.json" "$STAGE_DIR/etc/capabilities/mdns-sieve.json"

# Setup signing key
EPHEMERAL_KEY=""
if [ -n "$KEY_FILE" ] && [ -f "$KEY_FILE" ]; then
    echo "Using provided RSA signing key: $KEY_FILE"
    SIGN_KEY="$KEY_FILE"
    OUT_PUBKEY="${OUTPUT_DIR}/mdns-sieve-packaging.rsa.pub"
else
    echo "Generating ephemeral RSA signing key..."
    EPHEMERAL_KEY="/tmp/openwrt-ephemeral.rsa"
    rm -f "$EPHEMERAL_KEY"
    openssl genrsa -out "$EPHEMERAL_KEY" 2048
    chmod 600 "$EPHEMERAL_KEY"
    SIGN_KEY="$EPHEMERAL_KEY"
    OUT_PUBKEY="${OUTPUT_DIR}/mdns-sieve-openwrt-ephemeral.rsa.pub"
fi

openssl rsa -in "$SIGN_KEY" -pubout -out "$OUT_PUBKEY"

OUT_APK="${OUTPUT_DIR}/mdns-sieve-${PKGVER}-r${PKGREL}.openwrt.${ARCH}.apk"
rm -f "$OUT_APK"

apk mkpkg \
    -c deflate \
    --sign-key "$SIGN_KEY" \
    --info "name:mdns-sieve" \
    --info "version:${PKGVER}-r${PKGREL}" \
    --info "description:mDNS Sieve Reflector Daemon (OpenWrt)" \
    --info "arch:noarch" \
    --info "license:MIT" \
    --info "url:https://github.com/hypnoticnautilus/mdns-sieve" \
    --script "post-install:${SCRIPT_DIR}/scripts/post-install" \
    --script "post-upgrade:${SCRIPT_DIR}/scripts/post-upgrade" \
    --script "pre-deinstall:${SCRIPT_DIR}/scripts/pre-deinstall" \
    --files "$STAGE_DIR" \
    --output "$OUT_APK"

if [ -n "${HOST_UID:-}" ] && [ -n "${HOST_GID:-}" ]; then
    chown "${HOST_UID}:${HOST_GID}" "$OUT_APK" "$OUT_PUBKEY"
fi

# Clean up temporary staging workspace and ephemeral key
rm -rf "$STAGE_DIR"
if [ -n "$EPHEMERAL_KEY" ]; then
    rm -f "$EPHEMERAL_KEY"
fi

echo "OpenWrt APK and signing key successfully created in $OUTPUT_DIR"
