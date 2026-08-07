#!/bin/sh
set -eu

repository="${BREAKER_REPOSITORY:-JacobLinCool/Breaker}"
home="${HOME:-}"
install_dir="${BREAKER_INSTALL_DIR:-${home:+$home/.local/bin}}"
version="${BREAKER_VERSION:-latest}"

if [ -z "$home" ] && [ -z "${BREAKER_INSTALL_DIR:-}" ]; then
    echo "breaker: HOME is not set; set BREAKER_INSTALL_DIR explicitly" >&2
    exit 1
fi

case "$(uname -s):$(uname -m)" in
    Darwin:arm64) target="aarch64-apple-darwin" ;;
    Darwin:x86_64) target="x86_64-apple-darwin" ;;
    Linux:aarch64) target="aarch64-unknown-linux-gnu" ;;
    Linux:x86_64) target="x86_64-unknown-linux-gnu" ;;
    *)
        echo "breaker: unsupported platform $(uname -s)/$(uname -m)" >&2
        exit 1
        ;;
esac

case "$version" in
    latest) release_base="https://github.com/$repository/releases/latest/download" ;;
    v*) release_base="https://github.com/$repository/releases/download/$version" ;;
    *) release_base="https://github.com/$repository/releases/download/v$version" ;;
esac

archive="breaker-$target.tar.gz"
temporary_directory="$(mktemp -d)"
trap 'rm -rf "$temporary_directory"' EXIT HUP INT TERM

curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    "$release_base/$archive" \
    --output "$temporary_directory/$archive"
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    "$release_base/SHA256SUMS" \
    --output "$temporary_directory/SHA256SUMS"

expected_checksum="$(awk -v name="$archive" '$2 == name { print $1; exit }' "$temporary_directory/SHA256SUMS")"
if [ -z "$expected_checksum" ]; then
    echo "breaker: checksum for $archive was not published" >&2
    exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
    actual_checksum="$(sha256sum "$temporary_directory/$archive" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
    actual_checksum="$(shasum -a 256 "$temporary_directory/$archive" | awk '{ print $1 }')"
else
    echo "breaker: sha256sum or shasum is required to verify the download" >&2
    exit 1
fi

if [ "$actual_checksum" != "$expected_checksum" ]; then
    echo "breaker: checksum verification failed" >&2
    exit 1
fi

mkdir -p "$install_dir"
mkdir -p "$temporary_directory/extracted"
tar -xzf "$temporary_directory/$archive" -C "$temporary_directory/extracted"
if [ ! -f "$temporary_directory/extracted/$target/breaker" ]; then
    echo "breaker: release archive did not contain the expected binary" >&2
    exit 1
fi
install -m 0755 "$temporary_directory/extracted/$target/breaker" "$install_dir/breaker"

echo "Installed breaker to $install_dir/breaker"
case ":${PATH:-}:" in
    *:"$install_dir":*) ;;
    *) echo "Add $install_dir to PATH to run breaker" ;;
esac
