#!/usr/bin/env sh
set -eu

usage='usage: install.sh <control-url> <control-enrollment-key-file> <control-command-trust-bundle-file> <runtime-admission-trust-bundle-file> <egress-broker-image> <comma-separated-egress-hosts> <node-postgres-dsn-file>'
control_url=${1:?$usage}
control_enrollment_key_source=${2:?$usage}
control_command_trust_bundle_source=${3:?$usage}
runtime_admission_trust_bundle_source=${4:?$usage}
egress_broker_image=${5:?$usage}
egress_hosts=${6:?$usage}
database_dsn_source=${7:?$usage}
if [ "$(uname -s)" != Linux ]; then
  echo "Production Control-managed Docker Nodes require the Linux host firewall boundary" >&2
  exit 1
fi
case "$control_url" in
  https://*[!A-Za-z0-9:/.?=_-]*|https://)
    echo "control-url contains unsupported characters" >&2
    exit 1
    ;;
  https://*) ;;
  *)
    echo "control-url must use HTTPS" >&2
    exit 1
    ;;
esac
case "$egress_broker_image" in
  *[!A-Za-z0-9./:@_-]*|'')
    echo "egress-broker-image must be an immutable sha256 image reference or ID" >&2
    exit 1
    ;;
esac
case "$egress_broker_image" in
  sha256:*|*@sha256:*) ;;
  *)
    echo "egress-broker-image must be an immutable sha256 image reference or ID" >&2
    exit 1
    ;;
esac
test -f "$control_enrollment_key_source"
test -f "$control_command_trust_bundle_source"
test -f "$runtime_admission_trust_bundle_source"
test -f "$database_dsn_source"

egress_service_arguments=
old_ifs=$IFS
IFS=,
for egress_host in $egress_hosts; do
  case "$egress_host" in
    *[!A-Za-z0-9.-]*|''|.*|*.|*..*|*[!A-Za-z0-9])
      echo "egress destination contains an invalid hostname" >&2
      exit 1
      ;;
  esac
  egress_service_arguments="$egress_service_arguments --runtime-egress-destination $egress_host"
done
IFS=$old_ifs

package_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
source_binary="$package_dir/bin/praxis-node"
install_dir=${HOME:?}/.local/bin
data_dir=$HOME/.praxis-node
destination=$install_dir/praxis-node
temporary_binary=$install_dir/.praxis-node.installing
control_enrollment_key_file=$data_dir/control-enrollment-key
control_command_trust_bundle_file=$data_dir/control-command-trust-bundle.json
runtime_admission_trust_bundle_file=$data_dir/runtime-admission-trust-bundle.json
database_dsn_file=$data_dir/postgres.dsn

mkdir -p "$install_dir"
mkdir -p -m 0700 "$data_dir"
install -m 0600 "$database_dsn_source" "$database_dsn_file"
cp "$control_enrollment_key_source" "$control_enrollment_key_file"
chmod 0600 "$control_enrollment_key_file"
cp "$control_command_trust_bundle_source" "$control_command_trust_bundle_file"
chmod 0600 "$control_command_trust_bundle_file"
cp "$runtime_admission_trust_bundle_source" "$runtime_admission_trust_bundle_file"
chmod 0600 "$runtime_admission_trust_bundle_file"
cp "$source_binary" "$temporary_binary"
chmod 0755 "$temporary_binary"
mv -f "$temporary_binary" "$destination"

firewall_attestation_file=/run/praxis-runtime-firewall/attestation.json
if [ ! -f "$firewall_attestation_file" ]; then
  echo "Runtime host firewall is unavailable; run sudo ./install-host-firewall.sh first" >&2
  exit 1
fi
service_dir=$HOME/.config/systemd/user
service_file=$service_dir/praxis-node.service
mkdir -p "$service_dir"
cat > "$service_file.tmp" <<EOF
[Unit]
Description=Praxis Node
After=docker.service

[Service]
Type=simple
ExecStart=$destination --data-dir $data_dir --database-dsn-file $database_dsn_file --control-url $control_url --control-enrollment-key-file $control_enrollment_key_file --control-command-trust-bundle-file $control_command_trust_bundle_file --runtime-admission-trust-bundle-file $runtime_admission_trust_bundle_file --runtime-host-firewall-attestation-file $firewall_attestation_file --runtime-egress-broker-image $egress_broker_image$egress_service_arguments
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=default.target
EOF
mv -f "$service_file.tmp" "$service_file"
systemctl --user daemon-reload
systemctl --user enable --now praxis-node.service

echo "Praxis Node installed: $destination"
