#!/usr/bin/env sh
set -eu

binary=${1:?usage: package.sh <binary> <linux|macos|windows> <x86_64|aarch64> [output-directory]}
target=${2:?usage: package.sh <binary> <linux|macos|windows> <x86_64|aarch64> [output-directory]}
architecture=${3:?usage: package.sh <binary> <linux|macos|windows> <x86_64|aarch64> [output-directory]}
output_directory=${4:-dist}

case "$target" in linux|macos|windows) ;; *) echo "unsupported target: $target" >&2; exit 1 ;; esac
case "$architecture" in x86_64|aarch64) ;; *) echo "unsupported architecture: $architecture" >&2; exit 1 ;; esac
test -f "$binary"

root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
version=$(awk -F '"' '/^version = / { print $2; exit }' "$root/Cargo.toml")
package_name=praxis-node-$version-$target-$architecture
temporary=$(mktemp -d)
trap 'rm -rf "$temporary"' EXIT

mkdir -p "$temporary/$package_name/bin" "$output_directory"
if [ "$target" = windows ]; then
  cp "$binary" "$temporary/$package_name/bin/praxis-node.exe"
else
  cp "$binary" "$temporary/$package_name/bin/praxis-node"
  chmod 0755 "$temporary/$package_name/bin/praxis-node"
  if [ "$target" = linux ]; then
    cp "$root/deploy/install.sh" "$temporary/$package_name/install.sh"
    install -m 0755 "$root/deploy/install-member-gate.sh" "$temporary/$package_name/install-member-gate.sh"
    install -m 0755 "$root/deploy/publish-public-image.py" "$temporary/$package_name/publish-public-image.py"
    cp "$root/deploy/member-worker.py" "$temporary/$package_name/member-worker.py"
    cp "$root/deploy/provision-member.py" "$temporary/$package_name/provision-member.py"
    chmod 0755 "$temporary/$package_name/provision-member.py"
    cp "$root/deploy/install-host-firewall.sh" "$temporary/$package_name/install-host-firewall.sh"
    cp "$root/deploy/runtime-firewall.sh" "$temporary/$package_name/runtime-firewall.sh"
    chmod 0755 "$temporary/$package_name/install.sh" "$temporary/$package_name/install-host-firewall.sh" "$temporary/$package_name/runtime-firewall.sh"
  fi
fi
cp "$root/README.md" "$temporary/$package_name/README.md"

tar -czf "$output_directory/$package_name.tar.gz" -C "$temporary" "$package_name"
echo "Node package created: $output_directory/$package_name.tar.gz"
