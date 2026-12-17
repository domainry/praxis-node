#!/bin/sh
# Administrator installs a verified release independently of the Node account.
set -eu
umask 077
test "$(id -u)" = 0
account=${1:?Node service account}
node=${2:?pool node ID}
root=${3:?canonical XFS mount}
trust=${4:?Control command trust bundle}
package=$(dirname "$(realpath "$0")")
uid=$(id -u "$account")
test "$uid" -ge 1000
case "$account" in prx*) exit 1;; esac
case "$node" in pool-*) ;; *) exit 1;; esac
case "${node#pool-}" in *[!a-f0-9]*) exit 1;; esac
test "${#node}" = 37
case "$root" in /|*[!A-Za-z0-9_./-]*) exit 1;; esac
test "$(realpath -e "$root")" = "$root"
test "$(findmnt -rn -o FSTYPE --mountpoint "$root")" = xfs
uuid=$(findmnt -rn -o UUID --mountpoint "$root")
case "$uuid" in ''|*[!a-zA-Z0-9-]*) exit 1;; esac
test -s "$trust"
dir=/usr/local/libexec/praxis
conf=/etc/praxis-member
install -d -m 0700 "$dir" "$conf"
binding="$node $uid $root $uuid"
if test -e "$conf/binding"; then
    test "$(cat "$conf/binding")" = "$binding" || { echo 'Host binding changed' >&2; exit 1; }
fi
# Read from the invoking account via stdin. Never copy command trust or private keys.
install -d -o root -g root -m 0755 /etc/praxis-runtime
/usr/bin/python3 -I -c '
import base64,hashlib,json,os,sys,tempfile
raw=sys.stdin.buffer.read(1048577)
if not 0 < len(raw) <= 1048576:
    sys.exit("Invalid admission bundle size")
bundle=json.loads(raw)
keys=bundle.get("keys")
if (set(bundle) != {"contract_version","issuer","audience","keys"}
    or bundle["contract_version"] != "praxis-llm-guard-admission-trust-bundle-v1"
    or bundle["issuer"] != "praxis-llm-guard" or bundle["audience"] != "praxis-code-runtime"
    or not isinstance(keys,list) or not 1 <= len(keys) <= 32):
    sys.exit("Invalid admission trust bundle")
seen=set()
for key in keys:
    if set(key) != {"algorithm","key_id","public_key"} or key["algorithm"] != "Ed25519":
        sys.exit("Expected public Ed25519 keys only")
    data=base64.urlsafe_b64decode(key["public_key"]+"=")
    kid=hashlib.sha256(data).hexdigest()[:32]
    if (len(data)!=32 or base64.urlsafe_b64encode(data).decode().rstrip("=")!=key["public_key"]
        or key["key_id"]!=kid or kid in seen):
        sys.exit("Invalid admission public key")
    seen.add(kid)
directory="/etc/praxis-runtime"
with tempfile.NamedTemporaryFile(dir=directory,delete=False) as out:
    out.write(json.dumps(bundle,separators=(",",":")).encode())
    os.fchmod(out.fileno(),0o444)
os.replace(out.name,directory+"/admission-trust-bundle.json")
'
printf '%s\n' "$binding" > "$conf/binding"
install -m 0700 "$package/bin/praxis-node" "$dir/praxis-node"
install -m 0755 "$package/member-worker.py" /usr/local/bin/praxis-member-worker
install -m 0700 "$package/provision-member.py" "$dir/provision-member.py"
install -m 0600 "$trust" "$conf/trust.json"
cat >/etc/systemd/system/praxis-member.socket <<UNIT
[Unit]
Description=Praxis member admission socket
[Socket]
ListenStream=/run/praxis-member.sock
Accept=yes
SocketUser=$uid
SocketMode=0600
MaxConnections=4
RemoveOnStop=true
[Install]
WantedBy=sockets.target
UNIT
cat >/etc/systemd/system/praxis-member@.service <<UNIT
[Unit]
Description=Verify one Praxis allocation
RequiresMountsFor=$root
[Service]
Environment=PRAXIS_NODE_UID=$uid
Environment=PRAXIS_NODE_ID=$node
Environment=PRAXIS_VOLUME_DATA_DIR=$root
Environment=PRAXIS_VOLUME_DATA_UUID=$uuid
Environment=TOKIO_WORKER_THREADS=1
ExecStart=$dir/praxis-node admit-member
StandardInput=socket
StandardOutput=socket
StandardError=journal
RuntimeMaxSec=25
TimeoutStopSec=2
LimitCORE=0
PrivateTmp=yes
NoNewPrivileges=yes
UMask=0077
UNIT
chmod 0644 /etc/systemd/system/praxis-member.socket /etc/systemd/system/praxis-member@.service
systemctl daemon-reload
systemctl enable --now praxis-member.socket
