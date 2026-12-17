#!/bin/sh
# Local Docker baseline only. tmpfs exhaustion does not prove persistent volume quotas.
set -eu
image=${PRAXIS_TEST_IMAGE:-alpine:3.22}
first=
second=
cleanup() {
  for id in "$first" "$second"; do
    if [ -n "$id" ]; then docker rm -f "$id" >/dev/null; fi
  done
}
trap cleanup EXIT
start() {
  docker run -d --pull never --network none --read-only --user 10001:10001 \
    --cap-drop ALL --security-opt no-new-privileges --cpus 1 --cpuset-cpus "$1" \
    --memory 128m --memory-swap 128m --pids-limit 32 --tmpfs /tmp:size=4m,mode=1777 \
    "$image" sleep 120
}
first=$(start 1)
second=$(start 2)
check() {
  docker run --rm --pull never --network none --user 10001:10001 --cap-drop ALL \
    --security-opt no-new-privileges --read-only -v /sys/fs/cgroup:/run/praxis-cgroups:ro \
    "$image" sh -ec '
      cd /run/praxis-cgroups
      if test -d "docker/$1"; then cd "docker/$1"; else cd "system.slice/docker-$1.scope"; fi
      test "$(cat cpu.max)" = "100000 100000"
      test ! -e cpu.max.burst || test "$(cat cpu.max.burst)" = 0
      test "$(cat cpuset.cpus.effective)" = "$2"
      test "$(cat memory.max)" = 134217728
      test "$(cat memory.swap.max)" = 0
      test "$(cat pids.max)" = 32
    ' sh "$1" "$2"
}
check "$first" 1
check "$second" 2
docker exec "$first" sh -ec '
  if dd if=/dev/zero of=/tmp/full bs=1M count=6 2>/dev/null; then exit 1; fi
  test "$(wc -c </tmp/full)" = 4194304
'
docker exec "$second" sh -ec 'test ! -e /tmp/full; echo ok >/tmp/sentinel'
docker exec "$first" sh -ec '
  before=$(awk "/^oom_kill /{print \$2}" /sys/fs/cgroup/memory.events)
  if head -c 200000000 /dev/zero | tr "\000" x | sed "s/y/z/" >/dev/null; then exit 1; fi
  after=$(awk "/^oom_kill /{print \$2}" /sys/fs/cgroup/memory.events)
  test "$after" -gt "$before"
'
docker exec "$second" sh -ec 'test "$(cat /tmp/sentinel)" = ok; grep -qx "oom_kill 0" /sys/fs/cgroup/memory.events'
docker restart -t 1 "$first" >/dev/null
check "$first" 1
check "$second" 2
echo "CPU affinity, memory, swap, PID limits, private tmpfs, OOM isolation and restart verified"
