#!/bin/bash
# Run inside an isolated disposable VM only. Installs the temporary test trust
# bundle and allocates CPU 3 on the test filesystem. Never use a real Node.
set -eu -o pipefail
test "${PRAXIS_DISPOSABLE_VM:-}" = yes
test "$(id -u)" -ge 1000
export PRAXIS_RUNTIME_ENGINE=podman-crun
export PRAXIS_NODE_ID="${PRAXIS_GATE_ID:-pool-0123456789abcdef0123456789abcdef}"
root=${1:?dedicated XFS test mount}
test -x ./bin/praxis-node
test -x ./gate-test
umask 077
export TMPDIR="$(mktemp -d "$PWD/gate-state.XXXXXXXX")"
python3 - <<'PY'
import json,base64,pathlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,PublicFormat,NoEncryption
key=Ed25519PrivateKey.generate()
pathlib.Path('gate-test.seed').write_bytes(key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
pub=base64.urlsafe_b64encode(key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)).decode().rstrip('=')
pathlib.Path('gate-trust.json').write_text(json.dumps(dict(contractVersion="praxis-control-command-trust-bundle-v1",issuer="praxis-control",audience="praxis-node",keys=[dict(keyId="gate-test",algorithm="Ed25519",publicKey=pub)])))
PY
digest=$(printf gate-test-owner | sha256sum | cut -d' ' -f1)
user=prx${digest:0:24}
unit=praxis-worker-$digest.socket
trap 'unlink gate-test.seed; sudo systemctl disable --now praxis-member.socket "$unit"' EXIT
# Prepare the test image offline in the dedicated member store.
uuid=$(findmnt -rn -o UUID --mountpoint "$root")
sudo /usr/bin/python3 -I ./provision-member.py "$root" "$uuid" "$digest" 67108864 \
    --cpus 3 --memory-bytes 268435456 --pids 128 >/dev/null
uid=$(id -u "$user")
test "$uid" != "$(id -u)"
engine() (
    cd /
    sudo runuser -u "$user" -- env -i HOME="/home/$user" USER="$user" PATH=/usr/bin:/bin \
        XDG_RUNTIME_DIR="/run/user/$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
        podman --runtime=crun "$@"
)
# A failed run may leave this disposable fixture running. Preserve all mounted data.
if engine container exists praxis-runtime-gate-test-runtime; then
    engine rm --force praxis-runtime-gate-test-runtime
fi
# An offline OCI import can be untagged. Reuse the pinned fixture across reboots.
binding="$root/members/$digest/launch.json"
if sudo test -f "$binding"; then
    PRAXIS_GATE_IMAGE=$(sudo python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["image"])' "$binding")
else
    PRAXIS_GATE_IMAGE=""
fi
public=/var/lib/praxis-public-images
if test -z "$PRAXIS_GATE_IMAGE" || ! test -f "$public/${PRAXIS_GATE_IMAGE#sha256:}/index.json"; then
    if ! engine image exists localhost/gate-test:latest; then
        engine load <"${2:?local Alpine 3.22 archive}"
        engine create --name stage --network=none docker.io/library/alpine:3.22 sh -c \
            'echo ok >>/workspaces/check; echo ok >>/var/lib/praxis/check; mkdir -p /home/praxis/.codex/skills/example; echo ok >>/home/praxis/.codex/skills/example/SKILL.md; exec sleep 600'
        engine commit stage localhost/gate-test:latest
        engine rm stage
    fi
    PRAXIS_GATE_IMAGE=$(engine image inspect localhost/gate-test:latest --format '{{.Digest}}')
    # Only the disposable, locally built Alpine fixture is published here.
    stage=$(sudo -u "$user" mktemp -d)
    engine save --format oci-dir --uncompressed -o "$stage/image" localhost/gate-test:latest
    trusted=$(sudo mktemp -d /var/lib/praxis-test-layout.XXXXXXXX)
    sudo cp -R --no-preserve=ownership "$stage/image" "$trusted/layout"
    sudo python3 -I ./publish-public-image.py "$trusted/layout" localhost/gate-test:latest "$PRAXIS_GATE_IMAGE"
    sudo rm -rf -- "$trusted"
    sudo -u "$user" rm -rf -- "$stage"
fi
export PRAXIS_GATE_IMAGE
layout=$public/${PRAXIS_GATE_IMAGE#sha256:}
image_id=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["config"]["digest"][7:])' "$layout/blobs/sha256/${PRAXIS_GATE_IMAGE#sha256:}")
sudo -u "$user" test ! -w "$layout/index.json"
sudo -u "$user" test ! -w "$layout/blobs/sha256"
test ! -w "$layout"
if sudo python3 -I ./publish-public-image.py "$layout" localhost/wrong:latest "$PRAXIS_GATE_IMAGE"; then
    echo "unexpected image reassignment" >&2
    exit 1
fi
echo "Member and Node cannot write published image. Conflicting reference rejected."
if test "${PRAXIS_GATE_COLD:-}" = yes; then
    if engine image exists "$image_id"; then engine rmi "$image_id"; fi
    if engine image exists "$image_id"; then exit 1; fi
    echo "Removed disposable member image before first create"
fi
base="$root/members/$digest/data"
paths=(workspaces/check runtime/check home/.codex/skills/example/SKILL.md)
counts=()
for file in "${paths[@]}"; do
    if sudo test -f "$base/$file"; then counts+=("$(sudo wc -l "$base/$file" | awk '{print $1}')"); else counts+=(0); fi
done
sudo sh ./install-host-firewall.sh
export PRAXIS_VOLUME_DATA_DIR="$root" PRAXIS_VOLUME_DATA_UUID="$uuid"
if sed 's/"algorithm":/"private_key":"forbidden","algorithm":/' ./admission-public.json |
    sudo sh ./install-member-gate.sh "$(id -un)" "$PRAXIS_NODE_ID" "$root" ./gate-trust.json; then
    echo "Accepted unexpected key material" >&2
    exit 1
fi
sudo sh ./install-member-gate.sh "$(id -un)" "$PRAXIS_NODE_ID" "$root" ./gate-trust.json < ./admission-public.json
if test "${PRAXIS_DUAL_MEMBER:-}" = yes; then
    # Use the same fixed fixtures as TestLinuxApprovedMember. Only on a
    # disposable machine with CPU 4 free or already assigned to approved-owner.
    test -z "${PRAXIS_GATE_EGRESS:-}"
    test -f dual-members.py
    other=$(printf approved-owner | sha256sum | cut -d' ' -f1)
    cleanup_dual() {
        for job in $(jobs -pr); do kill "$job" 2>/dev/null || true; done
        unlink gate-test.seed
        python3 -I dual-members.py cleanup || true
        sudo systemctl disable --now praxis-member.socket "$unit" "praxis-worker-$other.socket"
    }
    trap cleanup_dual EXIT
    bash ./bootstrap-consumer.sh gate &
    first=$!
    bash ./bootstrap-consumer.sh approved &
    second=$!
    taskset -c 0,3,4 ./gate-test --ignored --exact state::tests::member_gate_tests::signed_allocation --nocapture | tee gate.log
    wait "$first"
    wait "$second"
    grep -q '1 passed; 0 failed' gate.log
    exit 0
fi
if test "${PRAXIS_TEST_NO_CONSUMER:-}" != yes; then
    (bash ./bootstrap-consumer.sh gate && bash ./bootstrap-consumer.sh gate) &
    consumer=$!
fi
./gate-test --ignored --exact state::tests::member_gate_tests::signed_allocation --nocapture | tee gate.log
if test "${PRAXIS_TEST_NO_CONSUMER:-}" = yes; then
    grep -q "Missing bootstrap receipt stopped the container" gate.log
    exit 0
fi
wait "$consumer"
grep -q '1 passed; 0 failed' gate.log
test "$(engine image inspect "$image_id" --format '{{.Digest}}')" = "$PRAXIS_GATE_IMAGE"
echo "Member store verified after create and restart"

for i in "${!paths[@]}"; do
    file="$base/${paths[$i]}"
    test "$(sudo stat -c %u "$file")" = "$uid"
    count=$(sudo wc -l "$file" | awk '{print $1}')
    test "$count" = "$((counts[i]+2))"
    echo "member uid=$uid ${paths[$i]} records=${counts[$i]}->$count"
done
test ! -r "$base/workspaces/check"
sudo runuser -u "$user" -- test ! -w "/run/praxis-worker-$digest.sock"
echo "Node cannot read member files. Member cannot write to worker socket."
