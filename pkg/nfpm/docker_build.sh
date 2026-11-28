#!/bin/sh
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUTPUT_DIR="$(pwd)"
ARCH=""

usage() {
    echo "Usage: $0 [-a arch] [-o outdir] <path-to-binary>"
    echo "Example: $0 -a aarch64 -o ./dist/aarch64 rs/target/aarch64-unknown-linux-musl/release/mdns-sieve"
    exit 1
}

while getopts "a:o:h" opt; do
    case "$opt" in
        a) ARCH="$OPTARG" ;;
        o) OUTPUT_DIR="$OPTARG" ;;
        h)
            echo "Usage: $0 [-a arch] [-o outdir] <path-to-binary>"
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

if [ -z "$ARCH" ]; then
    INFO=$(file -b "$BINARY" 2>/dev/null || true)
    case "$INFO" in
        *aarch64*|*AArch64*|*ARM\ aarch64*) ARCH="aarch64" ;;
        *x86-64*|*x86_64*) ARCH="x86_64" ;;
        *)
            echo "Error: Could not auto-detect architecture from '$INFO'. Pass -a x86_64 or -a aarch64." >&2
            exit 1
            ;;
    esac
fi

case "$ARCH" in
    x86_64|amd64)
        NFPM_ARCH="amd64"
        ;;
    aarch64|arm64)
        NFPM_ARCH="arm64"
        ;;
    *)
        echo "Error: Unsupported architecture '$ARCH'" >&2
        exit 1
        ;;
esac

if GIT_DESC="$(git -C "$PROJECT_DIR" describe --tags --match 'v*' --long 2>/dev/null)"; then
    DESC_PREFIX="${GIT_DESC%-*}"
    NFPM_RELEASE="${DESC_PREFIX##*-}"
    GIT_TAG="${DESC_PREFIX%-*}"
    NFPM_VERSION="${GIT_TAG#v}"
else
    NFPM_VERSION="0.0.0"
    NFPM_RELEASE="$(git -C "$PROJECT_DIR" rev-list --count HEAD 2>/dev/null || echo "0")"
fi

mkdir -p "$OUTPUT_DIR"
ABS_OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"
ABS_BINARY="$(cd "$(dirname "$BINARY")" && pwd)/$(basename "$BINARY")"

echo "Packaging mdns-sieve ${NFPM_VERSION}-${NFPM_RELEASE} (.deb and .rpm) for ${NFPM_ARCH}..."

for pkg_fmt in deb rpm; do
    docker run --rm \
        -u "$(id -u):$(id -g)" \
        -e "NFPM_ARCH=${NFPM_ARCH}" \
        -e "NFPM_VERSION=${NFPM_VERSION}" \
        -e "NFPM_RELEASE=${NFPM_RELEASE}" \
        -e "NFPM_BINARY=/tmp/mdns-sieve-bin" \
        -v "$PROJECT_DIR:/work:ro" \
        -v "$ABS_BINARY:/tmp/mdns-sieve-bin:ro" \
        -v "$ABS_OUTPUT_DIR:/output" \
        -w /output \
        goreleaser/nfpm:latest \
        pkg --config /work/pkg/nfpm/nfpm.yaml --packager "$pkg_fmt" --target /output
done

echo "Done! Generated .deb and .rpm packages in $OUTPUT_DIR:"
ls -lh "$ABS_OUTPUT_DIR"/*.deb "$ABS_OUTPUT_DIR"/*.rpm
