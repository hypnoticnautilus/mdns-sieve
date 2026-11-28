#!/usr/bin/env bash
set -euo pipefail

REPO="${1:?Usage: $0 <owner/repo> <tag> <files_dir> <out_file>}"
TAG="${2:?}"
FILES_DIR="${3:?}"
OUT_FILE="${4:?}"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

link_for() {
    local name="$1"
    printf '[`%s`](%s/%s)' "$name" "$BASE_URL" "$name"
}

{
    echo "### Downloads"
    echo ""
    echo "| Architecture | Binary Archive | APK Packages |"
    echo "| :--- | :--- | :--- |"

    for arch in x86_64 aarch64; do
        bin_cell="-"
        if [ -f "${FILES_DIR}/mdns-sieve-${arch}.tar.gz" ]; then
            bin_cell="$(link_for "mdns-sieve-${arch}.tar.gz")"
        fi

        apk_links=()
        for f in "${FILES_DIR}"/*."${arch}".apk; do
            [ -f "$f" ] && apk_links+=("$(link_for "$(basename "$f")")")
        done
        apk_cell="-"
        if [ "${#apk_links[@]}" -gt 0 ]; then
            apk_cell="$(printf '%s<br>' "${apk_links[@]}")"
            apk_cell="${apk_cell%<br>}"
        fi

        echo "| **${arch}** | ${bin_cell} | ${apk_cell} |"
    done

    for key_file in "${FILES_DIR}"/*.rsa.pub; do
        if [ -f "$key_file" ]; then
            echo ""
            echo "**APK Signing Key:** $(link_for "$(basename "$key_file")")"
            break
        fi
    done

    if [ -f "${FILES_DIR}/install.sh" ]; then
        echo ""
        echo "**Installer Script:** $(link_for "install.sh")"
    fi
} >> "$OUT_FILE"
