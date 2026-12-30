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
    echo "| Architecture | Binary Archive | Debian / Ubuntu (.deb) | Fedora / RHEL (.rpm) | Alpine Linux (.apk) | OpenWrt (.apk) |"
    echo "| :--- | :--- | :--- | :--- | :--- | :--- |"

    for arch in x86_64 aarch64; do
        deb_arch="amd64"
        if [ "$arch" = "aarch64" ]; then
            deb_arch="arm64"
        fi

        bin_cell="-"
        if [ -f "${FILES_DIR}/mdns-sieve-${arch}.tar.gz" ]; then
            bin_cell="$(link_for "mdns-sieve-${arch}.tar.gz")"
        fi

        deb_cell="-"
        for f in "${FILES_DIR}"/*_"${deb_arch}".deb; do
            [ -f "$f" ] && deb_cell="$(link_for "$(basename "$f")")" && break
        done

        rpm_cell="-"
        for f in "${FILES_DIR}"/*."${arch}".rpm; do
            [ -f "$f" ] && rpm_cell="$(link_for "$(basename "$f")")" && break
        done

        apk_links=()
        for f in "${FILES_DIR}"/*."${arch}".apk; do
            [ -f "$f" ] || continue
            case "$(basename "$f")" in
                *.openwrt.*) continue ;;
            esac
            apk_links+=("$(link_for "$(basename "$f")")")
        done
        apk_cell="-"
        if [ "${#apk_links[@]}" -gt 0 ]; then
            apk_cell="$(printf '%s<br>' "${apk_links[@]}")"
            apk_cell="${apk_cell%<br>}"
        fi

        openwrt_links=()
        for f in "${FILES_DIR}"/*.openwrt."${arch}".apk; do
            [ -f "$f" ] && openwrt_links+=("$(link_for "$(basename "$f")")")
        done
        openwrt_cell="-"
        if [ "${#openwrt_links[@]}" -gt 0 ]; then
            openwrt_cell="$(printf '%s<br>' "${openwrt_links[@]}")"
            openwrt_cell="${openwrt_cell%<br>}"
        fi

        echo "| **${arch}** | ${bin_cell} | ${deb_cell} | ${rpm_cell} | ${apk_cell} | ${openwrt_cell} |"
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
