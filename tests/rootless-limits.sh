#!/bin/bash
# Run only in an isolated disposable test VM with a dedicated XFS test mount.
# Creates two locked accounts. Destroy the test VM after collecting evidence.
set -eu -o pipefail
test "$(id -u)" = 0
test "${PRAXIS_DISPOSABLE_VM:-}" = yes
root=${1:?test XFS mount}
archive=$(realpath "${2:?local Alpine image archive}")
node=$(realpath "${3:?linux node binary}")
uuid=$(findmnt -rn -o UUID --mountpoint "$root")
provision=$(realpath "$(dirname "$0")/../deploy/provision-member.py")
digest() { printf %s "$1" | sha256sum | cut -d' ' -f1; }
a=$(digest "limits-a-$uuid")
b=$(digest "limits-b-$uuid")
owner() { printf 'prx%.24s' "$1"; }
volume() { printf '%s/members/%s/data' "$root" "$1"; }
as_member() {
    local user uid
    user=$(owner "$1")
    uid=$(id -u "$user")
    shift
    runuser -u "$user" -- env -i HOME="/home/$user" USER="$user" LOGNAME="$user" \
        PATH=/usr/bin:/bin XDG_RUNTIME_DIR="/run/user/$uid" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" "$@"
}
engine() {
    local member=$1
    shift
    as_member "$member" podman --runtime=crun "$@"
}
audit() {
    PRAXIS_VOLUME_DATA_DIR="$root" PRAXIS_VOLUME_DATA_UUID="$uuid" \
        "$node" verify-member "$1" "$2" 268435456 67108864 128
}
cd /
for member in "$a" "$b"; do
    cpu=1
    if [ "$member" = "$b" ]; then cpu=2; fi
    limits=(--cpus "$cpu" --memory-bytes 268435456 --pids 128)
    "$provision" "$root" "$uuid" "$member" 67108864 "${limits[@]}"
    "$provision" "$root" "$uuid" "$member" 67108864 "${limits[@]}"
    if "$provision" "$root" "$uuid" "$member" 134217728 "${limits[@]}"; then exit 1; fi
    if "$provision" "$root" "$uuid" "$(digest "overlap-$uuid")" 67108864 "${limits[@]}"; then exit 1; fi
    uid=$(id -u "$(owner "$member")")
    systemctl start "user@$uid.service"
    audit "$member" "$cpu"
    if audit "$member" 3; then exit 1; fi
    systemctl set-property --runtime "user-$uid.slice" MemoryMax=300M
    if audit "$member" "$cpu"; then exit 1; fi
    systemctl set-property --runtime "user-$uid.slice" MemoryMax=256M
    audit "$member" "$cpu"
    test "$(engine "$member" info --format '{{.Host.Security.Rootless}}')" = true
    engine "$member" load < "$archive"
done
test "$(id -u "$(owner "$a")")" != "$(id -u "$(owner "$b")")"
start() {
    local member=$1 cpu=$2 base
    base=$(volume "$member")
    engine "$member" run -d --init --name limits --pull=never --network=none --read-only \
        --userns=keep-id:uid=10001,gid=10001 --user 10001:10001 --cap-drop=ALL \
        --security-opt=no-new-privileges=true --security-opt=seccomp=/usr/share/containers/seccomp.json --cpus=1 --cpuset-cpus="$cpu" \
        --memory=128m --memory-swap=128m --pids-limit=32 --log-driver=none \
        -v "$base/workspaces:/workspaces" -v "$base/home:/home/praxis" \
        -v "$base/runtime:/var/lib/praxis" docker.io/library/alpine:3.22 sh -c 'trap "exit 0" TERM; while :; do sleep 1; done'
}
check() {
    local member=$1 cpu=$2 pid cgroup
    pid=$(engine "$member" inspect --format '{{.State.Pid}}' limits)
    cgroup=/sys/fs/cgroup$(awk -F: '/^0::/{print $3}' "/proc/$pid/cgroup")
    case "$cgroup" in /sys/fs/cgroup/user.slice/user-"$(id -u "$(owner "$member")")".slice/*) ;; *) exit 1;; esac
    echo "uid=$(id -u "$(owner "$member")") cpu=$cpu quota=$(cat "$cgroup/cpu.max") memory=$(cat "$cgroup/memory.max") swap=$(cat "$cgroup/memory.swap.max") pids=$(cat "$cgroup/pids.max")"
    grep -q '^NoNewPrivs:[[:space:]]*1$' "/proc/$pid/status"
    grep -q '^Seccomp:[[:space:]]*2$' "/proc/$pid/status"
    test "$(cat "$cgroup/cpu.max")" = "100000 100000"
    test "$(cat "$cgroup/cpuset.cpus.effective")" = "$cpu"
    test "$(cat "$cgroup/memory.max")" = 134217728
    test "$(cat "$cgroup/memory.swap.max")" = 0
    test "$(cat "$cgroup/pids.max")" = 32
    test "$(awk '/^Uid:/{print $2}' "/proc/$pid/status")" = "$(id -u "$(owner "$member")")"
}
start "$a" 1
start "$b" 2
check "$a" 1
check "$b" 2
saturate() {
    local member=$1 pid cgroup start before elapsed after usage
    pid=$(engine "$member" inspect --format '{{.State.Pid}}' limits)
    cgroup=/sys/fs/cgroup$(awk -F: '/^0::/{print $3}' "/proc/$pid/cgroup")
    before=$(awk '/^usage_usec /{print $2}' "$cgroup/cpu.stat")
    start=$(date +%s%6N)
    engine "$member" exec limits sh -ec '
        yes >/dev/null & p1=$!
        yes >/dev/null & p2=$!
        sleep 4
        kill "$p1" "$p2"
        wait
    '
    elapsed=$(( $(date +%s%6N) - start ))
    after=$(awk '/^usage_usec /{print $2}' "$cgroup/cpu.stat")
    usage=$((after-before))
    echo "uid=$(id -u "$(owner "$member")") two CPU workers used $usage us over $elapsed us"
    # Allow one 100 ms scheduling period across sampling boundaries.
    test "$usage" -ge 2000000 && test "$usage" -le $((elapsed+100000))
}
saturate "$a" & job_a=$!
saturate "$b" & job_b=$!
wait "$job_a"
wait "$job_b"
engine "$a" exec limits sh -ec '
    mkdir -p /home/praxis/.agents/skills/limits-test
    echo skill > /home/praxis/.agents/skills/limits-test/SKILL.md
    echo retained > /var/lib/praxis/state
    echo uncommitted > /workspaces/source
    dd if=/dev/zero of=/workspaces/data bs=1M count=32
    if dd if=/dev/zero of=/home/praxis/full bs=1M count=34; then exit 1; fi
    test "$(wc -c </home/praxis/full)" -gt 30000000
'
if as_member "$b" test -r "$(volume "$a")/workspaces/source"; then exit 1; fi
engine "$b" exec limits sh -ec '
    test ! -e /workspaces/source
    dd if=/dev/zero of=/home/praxis/own bs=1M count=2
'
xfs_quota -x -c "report -p -n -N" "$root"
engine "$a" exec limits truncate -s 0 /home/praxis/full
engine "$a" exec limits sh -ec '
    before=$(awk "/^oom_kill /{print \$2}" /sys/fs/cgroup/memory.events)
    if head -c 200000000 /dev/zero | tr "\000" x | sed "s/y/z/" >/dev/null; then exit 1; fi
    after=$(awk "/^oom_kill /{print \$2}" /sys/fs/cgroup/memory.events)
    echo "oom_kill=$after peak=$(cat /sys/fs/cgroup/memory.peak)"
    test "$after" -gt "$before"
'
engine "$b" exec limits sh -ec 'grep -qx "oom_kill 0" /sys/fs/cgroup/memory.events; test -s /home/praxis/own'
audit "$a" 1
audit "$b" 2
engine "$a" stop -t 1 limits
engine "$a" rm limits
start "$a" 1
check "$a" 1
check "$b" 2
engine "$a" exec limits sh -ec '
    grep -qx skill /home/praxis/.agents/skills/limits-test/SKILL.md
    grep -qx retained /var/lib/praxis/state
    grep -qx uncommitted /workspaces/source
'
for member in "$a" "$b"; do
    engine "$member" stop -t 1 limits
    engine "$member" rm limits
done
echo 'Verified distinct rootless accounts, cgroup v2 limits, shared per-user XFS quota, independent writes and persistence after container recreation'
