#!/usr/bin/env sh
set -efu
umask 077

usage='usage: install.sh <control-url> <control-enrollment-key-file> <control-command-trust-bundle-file> <runtime-admission-trust-bundle-file> <pool-identity-host|bridge-broker-image> <comma-separated-additional-egress-hosts>'
node_argument=
if [ -n "${PRAXIS_NODE_ID:-}" ]; then
  case "$PRAXIS_NODE_ID" in
    [!a-zA-Z0-9]*|*[!a-zA-Z0-9_.:-]*) echo "Invalid node identifier" >&2; exit 1 ;;
  esac
  test "${#PRAXIS_NODE_ID}" -le 128 || exit 1
  node_argument="--node-id $PRAXIS_NODE_ID"
fi
control_url=${1:?$usage}
control_enrollment_key_source=${2:?$usage}
control_command_trust_bundle_source=${3:?$usage}
runtime_admission_trust_bundle_source=${4:?$usage}
egress_target=${5:?$usage}
egress_hosts=${6?$usage}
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
case "${PRAXIS_NODE_ID:-}" in
  pool-*)
    case "$egress_target" in
      *[!a-zA-Z0-9.-]*|.*|*.|*..*|*[!a-zA-Z0-9]) exit 1 ;;
      *.*) ;;
      *) echo "Pool requires an Identity DNS host" >&2; exit 1 ;;
    esac
    egress_backend="--runtime-identity-host $egress_target"
    ;;
  *)
    test -n "$egress_hosts" || exit 1
    case "$egress_target" in
      *[!A-Za-z0-9./:@_-]*) exit 1 ;;
      sha256:*|*@sha256:*) ;;
      *) echo "Bridge requires a pinned broker image" >&2; exit 1 ;;
    esac
    egress_backend="--runtime-egress-broker-image $egress_target"
    ;;
esac
test -f "$control_enrollment_key_source"
test -f "$control_command_trust_bundle_source"
test -f "$runtime_admission_trust_bundle_source"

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

firewall_attestation_file=/run/praxis-runtime-firewall/attestation.json
if [ ! -f "$firewall_attestation_file" ]; then
  echo "Runtime host firewall is unavailable; run sudo ./install-host-firewall.sh first" >&2
  exit 1
fi
runtime_engine=${PRAXIS_RUNTIME_ENGINE:-podman-crun}
case "$HOME" in *[!A-Za-z0-9_./-]*|/|'') echo "Unsafe service home" >&2; exit 1;; esac
case "$HOME" in /*) ;; *) exit 1;; esac
test ! -L "$data_dir" || exit 1
storage_environment=
placement_arguments=
case "${PRAXIS_NODE_ID:-}" in
  pool-*)
    "$source_binary" check-member-egress "$egress_target" "$egress_hosts"
    /usr/bin/python3 -I -c 'import json,sys
if json.load(sys.stdin) != json.load(open("/etc/praxis-runtime/admission-trust-bundle.json")):
    sys.exit("Member admission keys differ from Node configuration")' < "$runtime_admission_trust_bundle_source"
    test -S /run/praxis-member.sock && test -w /run/praxis-member.sock || { echo "Install the member admission socket for this Node first" >&2; exit 1; }
    test "$runtime_engine" = podman-crun || { echo "Pool requires rootless Podman and crun" >&2; exit 1; }
    test "$(id -u)" -ne 0 || exit 1
    root=${PRAXIS_VOLUME_DATA_DIR:?dedicated data mount required}
    case "$root" in /|*[!A-Za-z0-9_./-]*) exit 1;; esac
    test "$(realpath -e -- "$root")" = "$root" || exit 1
    uuid=$(findmnt -rn -o UUID --mountpoint "$root")
    case "$uuid" in ''|*[!A-Za-z0-9-]*) echo "Missing or ambiguous disk UUID" >&2; exit 1;; esac
    test "$uuid" != "$(findmnt -rn -o UUID --mountpoint /)" || { echo "System disk is not a data pool" >&2; exit 1; }
    test "$(findmnt -rn -o FSTYPE --mountpoint "$root")" = xfs || exit 1
    flags=$(findmnt -rn -o OPTIONS --mountpoint "$root")
    for flag in rw nosuid nodev prjquota; do
      case ",$flags," in *,"$flag",*) ;; *) echo "Missing XFS option $flag" >&2; exit 1;; esac
    done
    storage_environment="Environment=PRAXIS_VOLUME_DATA_DIR=$root
Environment=PRAXIS_VOLUME_DATA_UUID=$uuid"
    if [ -n "${PRAXIS_CLOUD_PROVIDER:-}" ]; then
      provider=$PRAXIS_CLOUD_PROVIDER
      region=${PRAXIS_CLOUD_REGION:?cloud region required}
      zone=${PRAXIS_CLOUD_ZONE:-}
      case "$provider$region$zone" in *[!a-zA-Z0-9_.-]*) exit 1;; esac
      placement_arguments="--placement cloud --cloud-provider=$provider --cloud-region=$region"
      if [ -n "$zone" ]; then placement_arguments="$placement_arguments --cloud-availability-zone=$zone"; fi
    fi
    ;;
esac
case "$runtime_engine" in
  docker)
    after_unit="docker.service"
    ;;
  podman-crun)
    command -v podman >/dev/null 2>&1 || { echo "podman is required for podman-crun engine" >&2; exit 1; }
    command -v crun >/dev/null 2>&1 || { echo "crun is required for podman-crun engine" >&2; exit 1; }
    if [ ! -f /sys/fs/cgroup/cgroup.controllers ]; then
      echo "cgroup v2 is required for podman-crun engine" >&2
      exit 1
    fi
    test "$(podman info --format '{{.Host.Security.Rootless}}')" = true || exit 1
    for controller in cpu cpuset memory pids; do
      grep -qw "$controller" /sys/fs/cgroup/cgroup.controllers || { echo "Missing $controller" >&2; exit 1; }
    done
    after_unit="network-online.target"
    ;;
  *)
    echo "Unsupported PRAXIS_RUNTIME_ENGINE: $runtime_engine" >&2
    exit 1
    ;;
esac

test -x "$source_binary"
test -s "$control_enrollment_key_source"
test -s "$control_command_trust_bundle_source"
test -s "$runtime_admission_trust_bundle_source"
case "${PRAXIS_NODE_ID:-}" in
  pool-*)
    test -s "$data_dir/node-signing-key" || { echo "Run bin/praxis-node node-public-key before issuing the ticket" >&2; exit 1; }
    if [ -f "$data_dir/pool-node-id" ] && [ "$(cat "$data_dir/pool-node-id")" != "$PRAXIS_NODE_ID" ]; then
      echo "Already bound to a different pool node" >&2; exit 1
    fi
    printf '%s\n' "$PRAXIS_NODE_ID" > "$data_dir/pool-node-id"
    ;;
esac
mkdir -p "$install_dir"
mkdir -p -m 0700 "$data_dir"
cp "$control_enrollment_key_source" "$control_enrollment_key_file"
chmod 0600 "$control_enrollment_key_file"
cp "$control_command_trust_bundle_source" "$control_command_trust_bundle_file"
chmod 0600 "$control_command_trust_bundle_file"
cp "$runtime_admission_trust_bundle_source" "$runtime_admission_trust_bundle_file"
chmod 0600 "$runtime_admission_trust_bundle_file"
cp "$source_binary" "$temporary_binary"
chmod 0755 "$temporary_binary"
mv -f "$temporary_binary" "$destination"

service_dir=$HOME/.config/systemd/user
service_file=$service_dir/praxis-node.service
mkdir -p "$service_dir"
cat > "$service_file.tmp" <<EOF
[Unit]
Description=Praxis Node
After=$after_unit

[Service]
Type=simple
Environment=PRAXIS_RUNTIME_ENGINE=$runtime_engine
$storage_environment
Delegate=cpu cpuset memory pids
ExecStart=$destination $node_argument $placement_arguments --data-dir $data_dir --control-url $control_url --control-enrollment-key-file $control_enrollment_key_file --control-command-trust-bundle-file $control_command_trust_bundle_file --runtime-admission-trust-bundle-file $runtime_admission_trust_bundle_file --runtime-host-firewall-attestation-file $firewall_attestation_file $egress_backend$egress_service_arguments
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=default.target
EOF
mv -f "$service_file.tmp" "$service_file"
systemctl --user daemon-reload
systemctl --user enable praxis-node.service
systemctl --user restart praxis-node.service

echo "Praxis Node installed: $destination"
