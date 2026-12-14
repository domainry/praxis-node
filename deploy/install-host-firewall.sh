#!/usr/bin/env sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "install-host-firewall.sh must run as root" >&2
  exit 1
fi
if [ "$(uname -s)" != Linux ]; then
  echo "Praxis Runtime host firewall is only installed on Linux Docker hosts" >&2
  exit 1
fi

package_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
source_script=$package_dir/runtime-firewall.sh
destination=/usr/local/libexec/praxis-runtime-firewall
service_file=/etc/systemd/system/praxis-runtime-firewall.service
timer_file=/etc/systemd/system/praxis-runtime-firewall.timer

test -f "$source_script"
install -d -o root -g root -m 0755 /usr/local/libexec
install -o root -g root -m 0755 "$source_script" "$destination"

temporary_service=$(mktemp /etc/systemd/system/.praxis-runtime-firewall.service.XXXXXX)
temporary_timer=$(mktemp /etc/systemd/system/.praxis-runtime-firewall.timer.XXXXXX)
trap 'rm -f "$temporary_service" "$temporary_timer"' EXIT
cat > "$temporary_service" <<EOF
[Unit]
Description=Praxis Runtime host firewall reconciliation
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
ExecStart=$destination
User=root
Group=root
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ProtectKernelModules=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_NETLINK AF_UNIX
CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_ADMIN
RuntimeDirectory=praxis-runtime-firewall
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
EOF
cat > "$temporary_timer" <<'EOF'
[Unit]
Description=Refresh Praxis Runtime host firewall attestation

[Timer]
OnBootSec=0
OnUnitActiveSec=15
AccuracySec=1
Unit=praxis-runtime-firewall.service

[Install]
WantedBy=timers.target
EOF
chmod 0644 "$temporary_service" "$temporary_timer"
chown root:root "$temporary_service" "$temporary_timer"
mv -f "$temporary_service" "$service_file"
mv -f "$temporary_timer" "$timer_file"
systemctl daemon-reload
systemctl enable --now praxis-runtime-firewall.timer
systemctl start praxis-runtime-firewall.service

echo "Praxis Runtime host firewall installed"
