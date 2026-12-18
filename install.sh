#!/usr/bin/env bash
# Installs Syndicate Liaison: the binary, a config file and a systemd service.
# It starts nothing and sends nothing. Run as root. "--remove" takes it off again.
set -euo pipefail

VERSION=0.6.1
SHA256=009d8c4c3a3421d4b9c56614e24a8096f57196212d27d3123a6a91dfcfe2280f
REPO=https://raw.githubusercontent.com/korona-syndicate/syndicate-liaison
BIN=/usr/local/bin/syndicate-liaison
UNIT=/etc/systemd/system/syndicate-liaison.service
CONF=/etc/syndicate-liaison/liaison.toml

die() {
    echo "Syndicate Liaison: $*" >&2
    exit 1
}

main() {
    [ "$(id -u)" = 0 ] || die "run this as root (with sudo)."
    if [ "${1:-}" = --remove ]; then
        systemctl disable --now syndicate-liaison 2>/dev/null || true
        rm -f "$BIN" "$UNIT"
        systemctl daemon-reload 2>/dev/null || true
        echo "Removed. Your config and machine key are still in /etc/syndicate-liaison and"
        echo "/var/lib/syndicate-liaison."
        return
    fi
    [ "$(uname -s) $(uname -m)" = "Linux x86_64" ] || die "needs 64-bit Intel or AMD Linux."
    command -v curl >/dev/null || die "needs curl."

    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    echo "Downloading Syndicate Liaison $VERSION"
    curl -fsSL "$REPO/releases/syndicate-liaison-$VERSION-linux-x86_64" -o "$tmp/bin"
    curl -fsSL "$REPO/main/deploy/syndicate-liaison.service" -o "$tmp/unit"
    echo "$SHA256  $tmp/bin" | sha256sum -c --status || die "the download does not match its sha256."

    install -D -m 0755 "$tmp/bin" "$BIN"
    if [ ! -e "$CONF" ]; then
        mkdir -p "$(dirname "$CONF")"
        printf '%s\n' '# Where the decrypted shreds go on this server.' \
            'complete_out = "127.0.0.1:20708"' > "$CONF"
    fi
    if command -v systemctl >/dev/null; then
        install -D -m 0644 "$tmp/unit" "$UNIT"
        systemctl daemon-reload 2>/dev/null || true
    else
        echo "No systemd here: run it yourself with: syndicate-liaison run --egress"
    fi

    echo "Installed $BIN (sha256 checked)."
    echo
    echo "Next:"
    echo "  sudo syndicate-liaison login                     approve the code in My Account"
    echo "  sudo syndicate-liaison prime ams                 your region: ams, fra or ny"
    echo "  sudo systemctl enable --now syndicate-liaison    start it"
}

# Everything is in main, so a download that stops halfway runs nothing.
main "$@"
