#!/bin/sh
# Installs or upgrades Iris from a GitHub release, with a systemd service:
#   curl -fsSL https://raw.githubusercontent.com/BitrateLLC/Iris/main/install.sh | sudo sh
#   ... | sudo sh -s -- v0.1.4        a certain version
#   ... | sudo sh -s -- uninstall     keeps /etc/iris
# It never writes a configuration, and never restarts a running daemon.
set -eu

URL=https://github.com/BitrateLLC/Iris
BIN=/usr/local/bin
CONF=/etc/iris/iris.conf
UNIT=/etc/systemd/system/iris.service

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
systemd() { [ -d /run/systemd/system ]; }

uninstall() {
    if systemd && [ -e "$UNIT" ]; then
        systemctl disable --now iris
    fi
    rm -f "$BIN/irisd" "$BIN/irisctl" "$UNIT"
    if systemd; then systemctl daemon-reload; fi
    say "Iris was removed. The configuration is still in /etc/iris."
}

write_unit() {
    cat > "$UNIT" <<EOF
[Unit]
Description=Iris routing daemon
Documentation=$URL
Wants=network-online.target
After=network-online.target

[Service]
ExecStartPre=$BIN/irisd -p -c $CONF
ExecStart=$BIN/irisd -c $CONF
ExecReload=$BIN/irisctl configure
RuntimeDirectory=iris
Restart=on-failure
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
}

# Everything is in functions, so that nothing runs if the download of this script breaks off.
main() {
    [ "$(uname -s)" = Linux ] || die "Iris only runs on Linux"
    [ "$(id -u)" = 0 ] || die "run this as root, for example with sudo"
    if [ "${1:-}" = uninstall ]; then
        uninstall
        return
    fi
    for tool in curl tar sha256sum install; do
        command -v "$tool" >/dev/null || die "$tool is not installed"
    done
    case $(uname -m) in
        x86_64) arch=linux-amd64 ;;
        aarch64) arch=linux-arm64 ;;
        *) die "there are no binaries for $(uname -m); build Iris from source" ;;
    esac

    version=${1:-}
    if [ -z "$version" ]; then
        latest=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$URL/releases/latest") ||
            die "cannot find the latest release"
        version=${latest##*/}
    fi
    case $version in
        v[0-9]*) ;;
        *) die "'$version' is not a version like v0.1.4" ;;
    esac

    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    pkg=iris-$version-$arch
    say "Downloading Iris $version for $arch"
    for file in "$pkg.tar.gz" SHA256SUMS.txt; do
        curl -fsSL --retry 3 -o "$tmp/$file" "$URL/releases/download/$version/$file" ||
            die "cannot download $file of $version"
    done
    (cd "$tmp" && grep " $pkg.tar.gz\$" SHA256SUMS.txt | sha256sum -c - >/dev/null) ||
        die "the checksum of $pkg.tar.gz is wrong"
    tar -xzf "$tmp/$pkg.tar.gz" -C "$tmp"

    "$tmp/$pkg/irisd" --version >/dev/null ||
        die "the binaries do not run here, maybe because glibc is too old; build Iris from source"
    # Better now than when the service does not come back.
    if [ -e "$CONF" ] && ! "$tmp/$pkg/irisd" -p -c "$CONF"; then
        die "Iris $version cannot use the present $CONF; nothing was changed"
    fi

    install -d "$BIN" /etc/iris
    install -m 755 "$tmp/$pkg/irisd" "$tmp/$pkg/irisctl" "$BIN/"
    if systemd; then
        # Someone may have adapted it.
        [ -e "$UNIT" ] || write_unit
        systemctl daemon-reload
    fi
    say "Installed $("$BIN/irisd" --version) from $version"
    say

    if systemd && systemctl is-active --quiet iris; then
        say "The old version is still running. This switches over and interrupts all sessions:"
        say "  systemctl restart iris"
        return
    fi
    say "Next steps:"
    if [ ! -e "$CONF" ]; then
        say "  1. Write $CONF, see https://bitratellc.github.io/Iris/guide/first-session"
    else
        say "  1. Review $CONF"
    fi
    say "  2. Check it:        irisd -p -c $CONF"
    if systemd; then
        say "  3. Start Iris:      systemctl enable --now iris"
    else
        say "  3. Start Iris:      mkdir -p /run/iris && irisd -c $CONF"
    fi
    say "  4. Look at it:      irisctl show protocols"
    say "To forward packets, also turn on net.ipv4.ip_forward and net.ipv6.conf.all.forwarding."
}

main "$@"
