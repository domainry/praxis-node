#!/bin/bash
# Only for the disposable VM with the public Alpine fixture and dedicated CPU 4.
set -euo pipefail
test "${PRAXIS_DISPOSABLE_VM:-}" = yes
test "$(id -u)" -ge 1000
root=${1:?XFS mount}
export PRAXIS_VOLUME_DATA_DIR="$root"
PRAXIS_VOLUME_DATA_UUID=$(findmnt -rn -o UUID --mountpoint "$root")
export PRAXIS_VOLUME_DATA_UUID
export PRAXIS_NODE_ID="$PRAXIS_SMOKE_ID"
if test "$PRAXIS_SMOKE_SEQUENCE" = 2; then
    exec taskset -c 0,4 ./gate-test --ignored --exact control::pool_registration_smoke --nocapture
fi
if test "$PRAXIS_SMOKE_SEQUENCE" = 6; then
    test "$PRAXIS_LIMIT_DRIFT" = yes
else
    test "$PRAXIS_SMOKE_SEQUENCE" = 4
fi
if test "${PRAXIS_LIMIT_DRIFT:-}" = yes; then
    marker="$PRAXIS_SMOKE_DIR/persistence-marker"
    if test "$PRAXIS_SMOKE_SEQUENCE" = 4; then cat /proc/sys/kernel/random/uuid > "$marker"; fi
    export PRAXIS_FIXTURE_MARKER="$(cat "$marker")"
    [[ "$PRAXIS_FIXTURE_MARKER" =~ ^[a-f0-9-]{36}$ ]]
fi
digest=$(printf approved-owner | sha256sum | cut -d' ' -f1)
unit=praxis-worker-$digest.socket
base="$root/members/$digest"
before=0
skill="$base/data/home/.codex/skills/example/SKILL.md"
if sudo test -f "$skill"; then before=$(sudo wc -l "$skill" | awk '{print $1}'); fi
trap 'sudo systemctl disable --now praxis-member.socket "$unit" || true' EXIT
sudo sh ./install-host-firewall.sh
sudo sh ./install-member-gate.sh "$(id -un)" "$PRAXIS_NODE_ID" "$root" "$PRAXIS_SMOKE_DIR/trust.json" < ./admission-public.json
# CPUs 1-3 are held by the other fixtures. Leave CPU 0 for the system.
(bash ./bootstrap-consumer.sh approved) &
consumer=$!
taskset -c 0,4 ./gate-test --ignored --exact control::pool_registration_smoke --nocapture
wait "$consumer"
test "$(sudo wc -l "$skill" | awk '{print $1}')" = "$((before+1))"
test ! -r "$skill"
sudo python3 -I - "$base" <<'PY'
import json,sys
from pathlib import Path
base=Path(sys.argv[1])
binding=json.loads((base/"binding.json").read_text())
assert binding["cpus"]==[4] and binding["memory"]==1<<30 and binding["pids"]==128 and binding["bytes"]==64<<20
print("Host verified member uid",binding["uid"],"CPU 4, 1 GiB RAM, 128 PIDs, 64 MiB quota, Skill file persisted")
PY
