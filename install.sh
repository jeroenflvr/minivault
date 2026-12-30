#!/bin/sh
# Installs minivault on Linux and macOS:
#   curl -fsSL https://raw.githubusercontent.com/jeroenflvr/minivault/main/install.sh | sh
#
# MINIVAULT_VERSION      version to install, e.g. 0.2.0 (default: latest)
# MINIVAULT_INSTALL_DIR  where to put the binary (default: ~/.local/bin)
set -eu

fail() {
    echo "error: $*" >&2
    exit 1
}

download() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$2" "$1"
    else
        fail "curl or wget is required"
    fi || fail "cannot download $1"
}

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1"
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1"
    else
        fail "sha256sum or shasum is required"
    fi | cut -d ' ' -f 1
}

# Everything runs from main, so a partially downloaded script does nothing.
main() {
    case "$(uname -s)/$(uname -m)" in
        Linux/x86_64 | Linux/amd64) platform=linux-amd64 ;;
        Linux/aarch64 | Linux/arm64) platform=linux-arm64 ;;
        Darwin/arm64) platform=macos-arm64 ;;
        *) fail "no prebuilt binary for $(uname -s) $(uname -m)" ;;
    esac

    releases=https://github.com/jeroenflvr/minivault/releases
    version=${MINIVAULT_VERSION:-latest}
    if [ "$version" = latest ]; then
        url=$releases/latest/download
    else
        url=$releases/download/v${version#v}
    fi
    dir=${MINIVAULT_INSTALL_DIR:-$HOME/.local/bin}
    archive=minivault-$platform.tar.gz

    tmp=$(mktemp -d)
    staged=
    trap 'rm -rf "$tmp"; [ -z "$staged" ] || rm -f "$staged"' EXIT
    trap 'exit 1' HUP INT TERM

    echo "Downloading minivault ($version, $platform)"
    download "$url/$archive" "$tmp/$archive"
    download "$url/SHA256SUMS" "$tmp/SHA256SUMS"

    expected=$(awk -v name="$archive" '$2 == name { print $1 }' "$tmp/SHA256SUMS")
    actual=$(sha256 "$tmp/$archive")
    [ -n "$expected" ] || fail "no checksum published for $archive"
    [ "$expected" = "$actual" ] || fail "checksum mismatch for $archive"

    tar -xzf "$tmp/$archive" -C "$tmp" minivault
    mkdir -p "$dir"
    # Renaming within the directory also works while minivault is running.
    staged=$dir/.minivault-install-$$
    cp "$tmp/minivault" "$staged"
    chmod 755 "$staged"
    mv -f "$staged" "$dir/minivault"

    installed=$("$dir/minivault" version) || fail "$dir/minivault does not run on this system"
    echo "Installed $installed to $dir/minivault"
    case ":$PATH:" in
        *":$dir:"*) echo "Run 'minivault init' to get started." ;;
        *)
            echo "$dir is not in your PATH. Add this line to your shell profile:"
            echo "  export PATH=\"$dir:\$PATH\""
            ;;
    esac
}

main
