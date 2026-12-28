#!/bin/sh
# The .deb and .rpm of one Linux build.
#
#   build.sh x86_64|aarch64 VERSION DIR OUT
#
# DIR holds resocks5 and the license texts, as a release archive does. The
# packages are OUT/resocks5-<machine>.deb and .rpm, so that the addresses of the
# latest release do not change. NFPM names the nfpm executable.
set -eu

[ $# -eq 4 ] || {
    echo 'usage: build.sh x86_64|aarch64 VERSION DIR OUT' >&2
    exit 2
}
machine=$1
case "$machine" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *)
        echo "build.sh: no packages for $machine" >&2
        exit 2
        ;;
esac
config=$(cd "$(dirname "$0")" && pwd)/nfpm.yaml
source=$(cd "$3" && pwd)
mkdir -p "$4"
out=$(cd "$4" && pwd)

work=$(mktemp -d)
trap 'rm -rf "$work"' 0
mkdir "$work/pkgroot"
for name in resocks5 LICENSE-MIT LICENSE-APACHE THIRD-PARTY-LICENSES.txt; do
    cp "$source/$name" "$work/pkgroot/$name"
done

cd "$work"
for format in deb rpm; do
    VERSION=$2 ARCH=$arch "${NFPM:-nfpm}" package --config "$config" \
        --packager "$format" --target "$out/resocks5-$machine.$format"
done
