#!/bin/bash
# Alpine fixture only. Simulate the Goose CLI file handoff inside the container.
set -eu
test "${PRAXIS_DISPOSABLE_VM:-}" = yes
case "$1" in
    approved) owner=approved-owner; runtime=approved-runtime ;;
    gate) owner=gate-test-owner; runtime=gate-test-runtime ;;
    *) exit 1 ;;
esac
digest=$(printf %s "$owner" | sha256sum | cut -d' ' -f1)
user=prx${digest:0:24}
probe=/dev/null
mode=${PRAXIS_GATE_EGRESS:-no}
if test "$mode" = yes || test "$mode" = session; then
    probe=$PWD/member-egress
    test -s "$probe"
fi
cd /
for ((n=0;n<100;n++)); do
    if uid=$(id -u "$user" 2>/dev/null) && sudo -n runuser -u "$user" -- env -i \
        HOME="/home/$user" USER="$user" PATH=/usr/bin:/bin XDG_RUNTIME_DIR="/run/user/$uid" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
        podman --runtime=crun exec -i "praxis-runtime-$runtime" sh -ec '
            trust=$PRAXIS_ADMISSION_TRUST_BUNDLE_FILE
            test -r "$trust" && test ! -w "$trust"
            grep -q "praxis-llm-guard-admission-trust-bundle-v1" "$trust"
            p=/tmp/praxis-runtime-bootstrap
            test -f "$p" && test ! -L "$p" && test ! -e "$p-consumed"
            test "$(stat -c "%a:%u:%h" "$p")" = 600:10001:1
            test "$(wc -c <"$p")" -le 65536
            grep -qF "\"runtimeId\":\"$1\"" "$p"
            grep -qF "\"runtimeOwnerKey\":\"$2\"" "$p"
            grep -qF "\"bootstrapSecret\":" "$p"
            grep -qF "\"accessSecret\":" "$p"
            test "$(stat -c "%a:%u:%g" /run/praxis-runtime/state)" = 700:10001:10001
            test -w /run/praxis-runtime/state
            test -S /run/praxis-egress/proxy.sock
            test ! -w /run/praxis-egress
            if test "$2" = approved-owner; then
                # Observe one free-block counter from all three approved mounts.
                for dir in /workspaces /home/praxis /var/lib/praxis; do
                    test "$(stat -f -c %b:%S "$dir")" = 16384:4096
                    before=$(stat -f -c %a /workspaces)
                    file=$(mktemp "$dir/.quota.XXXXXXXX")
                    trap "rm -f $file" EXIT
                    dd if=/dev/zero of="$file" bs=1M count=1 conv=fsync
                    after=$(stat -f -c %a /workspaces)
                    test "$after" -le "$((before - 256))"
                    test "$(stat -f -c %a /home/praxis)" = "$after"
                    test "$(stat -f -c %a /var/lib/praxis)" = "$after"
                    rm "$file"
                    trap - EXIT
                done
                echo "All three persistent directories spend the same 64 MiB XFS quota"
                free=$(stat -f -c %a /workspaces)
                for dir in /tmp /var/tmp /run/praxis-runtime/state /dev/shm; do
                    file=$(mktemp "$dir/.memory.XXXXXXXX")
                    trap "rm -f $file" EXIT
                    dd if=/dev/zero of="$file" bs=1M count=4
                    # cgroup stats may lag a completed tmpfs write. Keep the
                    # file allocated until the kernel publishes the charge.
                    for attempt in $(seq 1 20); do
                        charged=$(grep "^shmem " /sys/fs/cgroup/memory.stat | cut -d" " -f2)
                        test "$charged" -lt 4194304 || break
                        sleep 0.05
                    done
                    test "$charged" -ge 4194304
                    test "$(stat -f -c %a /workspaces)" = "$free"
                    rm "$file"
                    trap - EXIT
                done
                echo "Temporary writes charged to member memory, XFS free blocks unchanged"
            fi
            if test "$3" = session; then
                tmp=$(mktemp /workspaces/.probe.XXXXXXXX)
                cat > "$tmp"
                chmod 700 "$tmp"
                "$tmp" session
                rm -f "$tmp"
                exit 0
            fi
            if test "$3" = yes; then
                tmp=$(mktemp /workspaces/.probe.XXXXXXXX)
                cat > "$tmp"
                chmod 700 "$tmp"
                if ! "$tmp"; then rm -f "$tmp"; exit 1; fi
                rm -f "$tmp"
            fi
            if test "$2" = approved-owner && test -n "$4"; then
                for dir in /workspaces /var/lib/praxis /home/praxis/.codex/skills/example; do
                    file="$dir/.restart-$4"
                    if test "$5" = 4; then
                        (set -C; echo "$4" > "$file")
                    else
                        test "$5" = 6 && test "$(cat "$file")" = "$4" || exit 1
                    fi
                done
            fi
            if test -n "$4" && test "$5" = 6; then
                test -s /home/praxis/.codex/skills/example/SKILL.md
                for dir in /workspaces /var/lib/praxis /home/praxis/.codex/skills/example; do
                    rm "$dir/.restart-$4"
                done
                echo "Read previous workspace, runtime and Skill markers inside restarted container"
            fi
            rm "$p"
            umask 077
            printf consumed > "$p-consumed"
        ' sh "$runtime" "$owner" "${PRAXIS_GATE_EGRESS:-no}" "${PRAXIS_FIXTURE_MARKER:-}" "${PRAXIS_SMOKE_SEQUENCE:-}" <"$probe" 2>/dev/null; then
        echo "Alpine consumer verified read-only admission keys, owner, runtime and mode 0600; deleted the bootstrap"
        exit 0
    fi
    sleep 0.2
done
exit 1
