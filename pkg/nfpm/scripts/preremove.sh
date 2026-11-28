#!/bin/sh
set -eu

# On deb: $1 = "remove" | "purge" (skip on "upgrade")
# On rpm: $1 = 0 means full uninstall ($1 >= 1 means upgrade)
case "${1:-}" in
    remove|purge|0)
        if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
            systemctl stop mdns-sieve >/dev/null 2>&1 || true
            systemctl disable mdns-sieve >/dev/null 2>&1 || true
        fi
        ;;
esac
