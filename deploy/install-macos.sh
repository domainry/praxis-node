#!/usr/bin/env sh
# Praxis Node native macOS (Apple Silicon / Intel) LaunchAgent installer
# Uses local SQLite state + Docker Desktop or Podman Machine Linux VM.
set -eu

usage='usage: install-macos.sh <control-url> <control-enrollment-key-file> <control-command-trust-bundle-file> <runtime-admission-trust-bundle-file> <egress-broker-image> <comma-separated-egress-hosts>'
if [ "$(uname -s)" != Darwin ]; then
  echo "install-macos.sh is for macOS (Darwin) hosts only" >&2
  exit 1
fi

node_id=${PRAXIS_NODE_ID:-}
if [ -n "$node_id" ]; then
  case "$node_id" in
    [!a-zA-Z0-9]*|*[!a-zA-Z0-9_.:-]*) echo "Invalid node identifier" >&2; exit 1 ;;
  esac
  test "${#node_id}" -le 128 || exit 1
fi

control_url=${1:?$usage}
control_enrollment_key_source=${2:?$usage}
control_command_trust_bundle_source=${3:?$usage}
runtime_admission_trust_bundle_source=${4:?$usage}
egress_broker_image=${5:?$usage}
egress_hosts=${6:?$usage}

case "$control_url" in
  https://*[!A-Za-z0-9:/.?=_-]*|http://*[!A-Za-z0-9:/.?=_-]*|https://|http://)
    echo "control-url contains unsupported characters" >&2; exit 1 ;;
  https://*|http://127.0.0.1*|http://localhost*) ;;
  *)
    echo "control-url must use HTTPS (or local loopback for local acceptance)" >&2; exit 1 ;;
esac

case "$egress_broker_image" in
  sha256:*|*@sha256:*) ;;
  *) echo "egress-broker-image must be pinned by sha256 digest" >&2; exit 1 ;;
esac

runtime_engine=${PRAXIS_RUNTIME_ENGINE:-docker}
case "$runtime_engine" in
  docker)
    command -v docker >/dev/null 2>&1 || { echo "Docker Desktop CLI not found" >&2; exit 1; }
    docker info >/dev/null 2>&1 || { echo "Docker Desktop daemon is not running" >&2; exit 1; }
    ;;
  podman-crun|podman)
    command -v podman >/dev/null 2>&1 || { echo "Podman CLI not found (install via brew install podman)" >&2; exit 1; }
    podman info >/dev/null 2>&1 || { echo "Podman machine is not running (run podman machine start)" >&2; exit 1; }
    ;;
  *)
    echo "Unsupported PRAXIS_RUNTIME_ENGINE: $runtime_engine" >&2; exit 1 ;;
esac

package_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
source_binary="$package_dir/bin/praxis-node"
install_dir="${HOME:?}/.local/bin"
data_dir="$HOME/Library/Application Support/praxis-node"
volume_data_dir=${PRAXIS_VOLUME_DATA_DIR:-$data_dir}
destination="$install_dir/praxis-node"

mkdir -p "$install_dir"
mkdir -p -m 0700 "$data_dir"
cp "$control_enrollment_key_source" "$data_dir/control-enrollment-key"
chmod 0600 "$data_dir/control-enrollment-key"
cp "$control_command_trust_bundle_source" "$data_dir/control-command-trust-bundle.json"
chmod 0600 "$data_dir/control-command-trust-bundle.json"
cp "$runtime_admission_trust_bundle_source" "$data_dir/runtime-admission-trust-bundle.json"
chmod 0600 "$data_dir/runtime-admission-trust-bundle.json"
if [ -x "$source_binary" ]; then
  cp "$source_binary" "$destination.installing"
  chmod 0755 "$destination.installing"
  mv -f "$destination.installing" "$destination"
fi

plist_dir="$HOME/Library/LaunchAgents"
plist_file="$plist_dir/io.praxis.node.plist"
mkdir -p "$plist_dir"

egress_xml=""
old_ifs=$IFS
IFS=,
for host in $egress_hosts; do
  egress_xml="$egress_xml
    <string>--runtime-egress-destination</string>
    <string>$host</string>"
done
IFS=$old_ifs

node_id_xml=""
if [ -n "$node_id" ]; then
  node_id_xml="
    <string>--node-id</string>
    <string>$node_id</string>"
fi

cat > "$plist_file" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>io.praxis.node</string>
  <key>ProgramArguments</key>
  <array>
    <string>$destination</string>$node_id_xml
    <string>--data-dir</string>
    <string>$data_dir</string>
    <string>--control-url</string>
    <string>$control_url</string>
    <string>--control-enrollment-key-file</string>
    <string>$data_dir/control-enrollment-key</string>
    <string>--control-command-trust-bundle-file</string>
    <string>$data_dir/control-command-trust-bundle.json</string>
    <string>--runtime-admission-trust-bundle-file</string>
    <string>$data_dir/runtime-admission-trust-bundle.json</string>
    <string>--runtime-egress-broker-image</string>
    <string>$egress_broker_image</string>$egress_xml
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PRAXIS_RUNTIME_ENGINE</key>
    <string>$runtime_engine</string>
    <key>PRAXIS_VOLUME_DATA_DIR</key>
    <string>$volume_data_dir</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
EOF

echo "Praxis Node macOS LaunchAgent written: $plist_file"
echo "Load with: launchctl bootstrap gui/\$(id -u) \"$plist_file\""
