#!/bin/sh
set -eu

if ! id mdns-sieve >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
        useradd --system --no-create-home --shell /usr/sbin/nologin mdns-sieve
    elif command -v adduser >/dev/null 2>&1; then
        adduser --system --no-create-home --group mdns-sieve
    fi
fi

mkdir -p /etc/mdns-sieve
if id mdns-sieve >/dev/null 2>&1; then
    chown -R mdns-sieve:mdns-sieve /etc/mdns-sieve
fi

if command -v restorecon >/dev/null 2>&1; then
    restorecon -v /usr/bin/mdns-sieve >/dev/null 2>&1 || true
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable mdns-sieve >/dev/null 2>&1 || true
    systemctl restart mdns-sieve >/dev/null 2>&1 || true
fi
