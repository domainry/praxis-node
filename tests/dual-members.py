"""Isolated VM only. Exercise two signed member assignments on the same Node."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import pwd
import subprocess as sp
import sys
import time

if os.environ.get("PRAXIS_DISPOSABLE_VM") != "yes" or os.environ.get("PRAXIS_DUAL_MEMBER") != "yes" or not __debug__:
    raise SystemExit("requires disposable dual-member fixture")

root = Path(os.environ["PRAXIS_VOLUME_DATA_DIR"])
assert root.is_mount() and root != Path("/")
MiB = 1 << 20


class Member:
    def __init__(self, key, runtime, cpu, memory):
        self.key = key
        self.name = "praxis-runtime-" + runtime
        self.digest = hashlib.sha256(key.encode()).hexdigest()
        self.user = "prx" + self.digest[:24]
        self.uid = pwd.getpwnam(self.user).pw_uid
        self.group = Path(f"/sys/fs/cgroup/user.slice/user-{self.uid}.slice")
        self.cpu = cpu
        self.memory = memory * MiB
        self.engine = ["sudo", "-n", "runuser", "-u", self.user, "--", "env", "-i",
                       f"HOME=/home/{self.user}", f"USER={self.user}", "PATH=/usr/bin:/bin",
                       f"XDG_RUNTIME_DIR=/run/user/{self.uid}",
                       f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{self.uid}/bus",
                       "podman", "--runtime=crun"]

    def read(self, name):
        return (self.group / name).read_text().strip()

    def counter(self, name, key):
        return int(dict(line.split() for line in self.read(name).splitlines())[key])

    def run(self, *args, check=True):
        return sp.run([*self.engine, *args], cwd="/", stdin=sp.DEVNULL, text=True,
                      stdout=sp.PIPE, timeout=22, check=check)

    def inside(self, script):
        return self.run("exec", self.name, "sh", "-ec", script)

    def limits(self):
        assert self.uid >= 1000 and self.uid != os.getuid()
        assert self.read("cpuset.cpus.effective") == str(self.cpu)
        quota, period = map(int, self.read("cpu.max").split())
        assert quota == period and period > 0
        assert self.read("cpu.max.burst") == "0"
        assert int(self.read("memory.max")) == self.memory and self.read("memory.swap.max") == "0"
        assert self.read("pids.max") == "128"
        assert self.run("inspect", "--format", "{{.State.Running}}", self.name).stdout.strip() == "true"
        print(f"member uid={self.uid} CPU={self.cpu} quota={quota}/{period} memory={self.memory} "
              "swap=0 pids=128 burst=0", flush=True)

    def pressure(self):
        # Finite input and a wall-clock cap even if an assertion fails.
        before = self.counter("cpu.stat", "usage_usec")
        start = time.monotonic()
        self.inside("""
            for n in 1 2 3; do
                timeout 5 sha256sum /dev/zero >/dev/null 2>&1 &
            done
            wait
        """)
        elapsed = time.monotonic() - start
        usage = (self.counter("cpu.stat", "usage_usec") - before) / 1e6
        print(f"uid={self.uid} elapsed={elapsed:.2f}s charged={usage:.2f} CPU seconds", flush=True)
        assert 3.0 < usage <= elapsed + 0.25

    def ping(self):
        self.inside("""
            f=$(mktemp /workspaces/.live.XXXXXXXX)
            echo live > "$f"
            test "$(cat "$f")" = live
            rm "$f"
        """)


a = Member("gate-test-owner", "gate-test-runtime", 3, 256)
b = Member("approved-owner", "approved-runtime", 4, 1024)
assert a.uid != b.uid
if sys.argv[1:] == ["cleanup"]:
    for m in (a, b):
        m.run("stop", "--ignore", "--time=2", m.name, check=False)
    sys.exit(0)

if sys.argv[1:] == ["drift"]:
    # Reduce the peer's quota only. Never grant more than its signed limit.
    b.limits()
    original = b.read("cpu.max")
    quota, period = map(int, original.split())
    control = b.group / "cpu.max"

    def set_quota(value):
        sp.run(["sudo", "-n", "tee", str(control)], input=value + "\n", text=True,
               stdout=sp.DEVNULL, check=True, timeout=5)
        assert b.read("cpu.max") == value

    try:
        start = time.monotonic()
        set_quota(f"{quota // 2} {period}")
        while time.monotonic() - start < 20:
            if b.run("inspect", "--format", "{{.State.Running}}", b.name).stdout.strip() == "false":
                break
            time.sleep(0.2)
        else:
            raise AssertionError("member still running after quota drift")
        print(f"CPU quota drift stopped B after {time.monotonic()-start:.2f}s", flush=True)
    finally:
        set_quota(original)
    print(f"Restored and verified B cpu.max={original}", flush=True)
    sys.exit(0)

assert not sys.argv[1:]
for m, peer in ((a, b), (b, a)):
    m.limits()
    other = root / "members" / peer.digest / "data" / "workspaces" / "check"
    sp.run(["sudo", "-n", "test", "-s", other], check=True)
    result = sp.run(["sudo", "-n", "runuser", "-u", m.user, "--", "test", "-r", other])
    assert result.returncode == 1
print("Both host member accounts denied read access to the peer fixture", flush=True)

with ThreadPoolExecutor(2) as pool:
    list(pool.map(Member.pressure, (a, b)))

# Read counters directly so a failed exec cannot mimic an OOM kill.
for target, peer in ((a, b), (b, a)):
    before = [m.counter("memory.events", "oom_kill") for m in (target, peer)]
    target.limits()
    size = target.memory // MiB + 64
    target.run("exec", "-d", target.name, "dd", "if=/dev/zero", "of=/dev/null",
               f"bs={size}M", "count=1")
    checks = 0
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        peer.ping()
        checks += 1
        if target.counter("memory.events", "oom_kill") > before[0]:
            break
        time.sleep(0.15)
    kills = [m.counter("memory.events", "oom_kill") - n for m, n in zip((target, peer), before)]
    print(f"uid={target.uid} memory pressure kills=[target,peer]={kills} "
          f"slice_peak={target.read('memory.peak')} peer_writes={checks}", flush=True)
    assert kills == [1, 0] and checks > 0
    target.ping()
    peer.ping()

# Hold an anonymous file open until Node detects exhaustion and stops A.
with sp.Popen(["sudo", "-n", "-u", a.user, "python3", "-I", "-c",
               Path("member-pressure.py").read_text(), str(root), a.key],
              stdin=sp.PIPE, stdout=sp.PIPE, text=True) as fill:
    try:
        print("-1", file=fill.stdin, flush=True)
        assert fill.stdout.readline().strip() == "ok"
        deadline = time.monotonic() + 20
        writes = 0
        while time.monotonic() < deadline:
            b.ping()
            writes += 1
            if a.run("inspect", "--format", "{{.State.Running}}", a.name).stdout.strip() == "false":
                break
            time.sleep(0.2)
        else:
            raise AssertionError("full member still running")
        b.ping()
        print(f"member A stopped on disk exhaustion, peer writes={writes+1}", flush=True)
    finally:
        fill.stdin.close()
        assert fill.wait(timeout=5) == 0
