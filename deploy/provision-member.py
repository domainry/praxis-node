#!/usr/bin/python3 -I
"""Admin-only provisioning for a dedicated XFS pool. Never accept client paths."""
import argparse
import fcntl
import hashlib
import json
import os
import pwd
import re
import stat
import subprocess
import tempfile
import time
from pathlib import Path

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def run(*args):
    return subprocess.check_output(args, text=True, env=ENV, stderr=subprocess.STDOUT).strip()


def trusted_directory(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
            f"unsafe storage directory {path}")


def subordinate(path, name):
    ranges = []
    for line in Path(path).read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        owner, start, size = line.split(":")
        ranges.append((owner, int(start), int(start) + int(size)))
    selected = [r for r in ranges if r[0] == name]
    require(len(selected) == 1, f"expected one delegated range in {path}")
    _, start, end = selected[0]
    require(start >= 65536 and end - start >= 65536, "insufficient subordinate range")
    require(all(other == name or high <= start or low >= end for other, low, high in ranges),
            f"overlapping subordinate IDs in {path}")
    return [start, end]


def cpu_set(text):
    cpus = set()
    for part in text.split(","):
        start, _, end = part.partition("-")
        low, high = int(start), int(end or start)
        require(0 <= low <= high < 1048576, "invalid CPU range")
        for index in range(low, high + 1):
            require(index not in cpus, "duplicate CPU")
            cpus.add(index)
    return cpus


def replace_file(path, content, mode=0o600, gid=0):
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as target:
        os.fchown(target.fileno(), 0, gid)
        os.fchmod(target.fileno(), mode)
        target.write(content)
        target.flush()
        os.fsync(target.fileno())
    os.replace(target.name, path)
    sync_dir(path.parent)


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def slice_policy(cpus, memory, pids):
    cpu_list = ",".join(map(str, sorted(cpus)))
    return ("[Slice]\n" + f"AllowedCPUs={cpu_list}\nCPUQuota={100 * len(cpus)}%\n"
            + f"MemoryMax={memory}\nMemorySwapMax=0\nTasksMax={pids}\n")


def limit_account(uid, cpus, memory, pids, previous=None):
    # Root owns the slice above all user services and container scopes.
    unit = f"user-{uid}.slice"
    directory = Path("/etc/systemd/system") / (unit + ".d")
    directory.mkdir(exist_ok=True)
    trusted_directory(directory)
    policy = directory / "90-praxis.conf"
    content = slice_policy(cpus, memory, pids)
    if previous:
        old = slice_policy(previous["cpus"], previous["memory"], previous["pids"])
        require(policy.read_text() in (old, content), "unexpected parent limits")
        if policy.read_text() != content:
            replace_file(policy, content, 0o644)
    if not policy.exists():
        with policy.open("x") as output:
            output.write(content)
    require(policy.read_text() == content, "existing parent limits differ")
    # Delegate only this member's subtree. The parent slice stays root-owned.
    service = f"user@{uid}.service"
    directory = Path("/etc/systemd/system") / (service + ".d")
    directory.mkdir(exist_ok=True)
    trusted_directory(directory)
    delegate = directory / "90-praxis.conf"
    content = "[Service]\nDelegate=cpu cpuset memory pids\n"
    if not delegate.exists():
        with delegate.open("x") as output:
            output.write(content)
    require(delegate.read_text() == content, "member delegation drift")
    run("systemctl", "daemon-reload")
    run("systemctl", "start", service)
    group = Path("/sys/fs/cgroup/user.slice") / unit
    controllers = (group / service / "cgroup.controllers").read_text().split()
    require({"cpu", "cpuset", "memory", "pids"} <= set(controllers), "missing delegated controllers")
    read = lambda key: (group / key).read_text().strip()
    quota, period = map(int, read("cpu.max").split())
    require(period > 0 and quota == period * len(cpus) and
            cpu_set(read("cpuset.cpus.effective")) == cpus, "parent CPU limit drift")
    require(not (group / "cpu.max.burst").exists() or read("cpu.max.burst") == "0", "burst enabled")
    require(int(read("memory.max")) == memory and read("memory.swap.max") == "0"
            and int(read("pids.max")) == pids, "parent memory or process limit drift")


def activate_worker(base, binding, runtime, image, reference, node_uid, existing_only):
    require(re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", runtime), "invalid runtime ID")
    require(node_uid >= 1000 and node_uid != binding["uid"], "invalid Node account")
    name = binding["account"]
    uid = binding["uid"]
    # Only the Node may publish sockets. The member can traverse this directory.
    bridge = Path("/run/praxis-egress-" + binding["owner"])
    if not bridge.exists():
        bridge.mkdir(mode=0o700)
        os.chown(bridge, node_uid, binding["gid"])
        bridge.chmod(0o710)
    meta = bridge.lstat()
    require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == node_uid
            and meta.st_gid == binding["gid"] and stat.S_IMODE(meta.st_mode) == 0o710,
            "invalid member proxy directory")
    manifest = base / "launch.json"
    if not existing_only:
        require(re.fullmatch(r"sha256:[a-f0-9]{64}", image)
                and re.fullmatch(r"[a-z0-9][a-z0-9._:/-]{0,254}", reference), "invalid image")
        assignment = hashlib.sha256((binding["owner"] + "/" + runtime + "/" + image).encode()).hexdigest()
        payload = dict(binding, runtime=runtime, image=image, reference=reference, assignment=assignment)
        if not manifest.exists():
            with manifest.open("x") as target:
                os.fchown(target.fileno(), 0, binding["gid"])
                os.fchmod(target.fileno(), 0o640)
                json.dump(payload, target, sort_keys=True)
                target.flush()
                os.fsync(target.fileno())
        require(json.loads(manifest.read_text()) == payload, "changed allocation requires explicit retirement")
    require(manifest.is_file() and json.loads(manifest.read_text())["runtime"] == runtime,
            "missing or changed runtime")
    unit = "praxis-worker-" + binding["owner"]
    units = Path("/etc/systemd/system")
    files = {
        ".socket": f"""[Socket]
ListenStream=/run/{unit}.sock
SocketUser={node_uid}
SocketMode=0600
Accept=yes
MaxConnections=8
RemoveOnStop=true
[Install]
WantedBy=sockets.target
""",
        "@.service": f"""[Unit]
Requires=user@{uid}.service
After=user@{uid}.service
RequiresMountsFor={base}
[Service]
User={name}
Slice=user-{uid}.slice
Environment=XDG_RUNTIME_DIR=/run/user/{uid}
Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus
ExecStart=/usr/local/bin/praxis-member-worker {base}
StandardInput=socket
StandardOutput=socket
StandardError=journal
LimitCORE=0
RuntimeMaxSec=90
UMask=0077
"""}
    for suffix, text in files.items():
        path = units / (unit + suffix)
        if not path.exists():
            with path.open("x") as output:
                output.write(text)
                os.fchmod(output.fileno(), 0o644)
        require(path.read_text() == text, "member worker service drift")
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", unit + ".socket")


def resize(base, current, target, worker):
    # Pool lock protects capacity. The stable data inode serializes with both
    # permit publication and the unprivileged worker, even across renames.
    lock = os.open(base / "data", os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        resize_locked(base, current, target, worker)
    finally:
        os.close(lock)


def resize_locked(base, current, target, worker):
    journal = base / "resize.json"
    pending = json.loads(journal.read_text()) if journal.exists() else None
    previous = pending["previous"] if pending else current
    require(worker.runtime and not worker.existing_only and worker.create_fence > 0
            and 0 < worker.create_issued < worker.create_expires
            and worker.create_expires > time.time_ns() // 1000000, "signed create required")
    require(not pending or (target == pending["target"] and current in (previous, target)
                            and worker.create_fence >= pending["fence"]), "different change pending")
    require(dict(previous, cpus=target["cpus"], memory=target["memory"]) == target
            and set(previous["cpus"]) <= set(target["cpus"])
            and previous["memory"] <= target["memory"] and previous != target,
            "only CPU and memory increases supported")
    launch = base / "launch.json"
    manifest = json.loads(launch.read_text())
    require(manifest["runtime"] == worker.runtime and manifest["image"] == worker.image
            and manifest["reference"] == worker.reference
            and all(manifest[k] == v for k, v in previous.items()) or
            (pending and manifest == dict(pending["manifest"], **target)
             and manifest["runtime"] == worker.runtime and manifest["image"] == worker.image
             and manifest["reference"] == worker.reference), "changed runtime or image")
    permit = base / "permit.json"
    last = json.loads(permit.read_text())
    require(worker.create_fence > last["fence"] or
            (pending and last.get("action") == "resize" and worker.create_fence == last["fence"]
             and worker.create_issued >= last["issued"]), "stale resize")
    uid = target["uid"]
    account = target["account"]
    podman = ["runuser", "-u", account, "--", "env", "-i", f"HOME=/home/{account}",
              f"USER={account}", "PATH=/usr/bin:/bin", f"XDG_RUNTIME_DIR=/run/user/{uid}",
              f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus", "/usr/bin/podman", "--runtime=crun"]
    name = "praxis-runtime-" + worker.runtime
    exists = subprocess.run([*podman, "container", "exists", name], env=ENV).returncode
    require(exists in (0, 1), "cannot determine container status")
    if exists == 0:
        info = json.loads(run(*podman, "container", "inspect", name))[0]
        require(info["Config"]["Labels"]["io.praxis.assignment"] == manifest["assignment"]
                and info["State"]["Status"] in ("configured", "created", "exited", "stopped")
                and not info["State"]["Running"], "stop the assigned container first")
    if not pending:
        replace_file(journal, json.dumps(dict(previous=previous, target=target,
                                              manifest=manifest, fence=worker.create_fence)))
    # Invalidate all older grants before changing limits. A crash leaves a
    # durable reservation and only a matching signed create can resume it.
    replace_file(permit, json.dumps(dict(action="resize", fence=worker.create_fence,
                                         issued=worker.create_issued, expires=0)), 0o640, target["gid"])
    if exists == 0:
        run(*podman, "rm", name)
    limit_account(uid, set(target["cpus"]), target["memory"], target["pids"], previous)
    replace_file(base / "binding.json", json.dumps(target, sort_keys=True))
    replace_file(launch, json.dumps(dict(manifest, **target), sort_keys=True), 0o640, target["gid"])
    journal.unlink()
    sync_dir(base)


def provision(root, uuid, owner, size, cpus, memory, pids, existing_only, worker):
    require(os.geteuid() == 0, "requires a trusted host administrator")
    require(re.fullmatch(r"/[A-Za-z0-9_/.-]+", str(root)) and root.resolve(strict=True) == root,
            "expected canonical mount path")
    for directory in [*root.parents, root]:
        trusted_directory(directory)
    require(re.fullmatch("[a-f0-9]{64}", owner), "expected SHA256 of the runtime owner key")
    require(0 < size < 2**63 and size % 4096 == 0, "invalid approved volume size")
    require(cpus <= os.sched_getaffinity(0) and 0 not in cpus, "CPU outside available member set")
    require(memory >= 128 * 1024**2 and memory % 4096 == 0 and 32 <= pids < 2**31,
            "invalid memory or PID allowance")
    actual, fs, flags = run("findmnt", "-rn", "-o", "UUID,FSTYPE,OPTIONS", "--mountpoint", root).split()
    require(actual == uuid and fs == "xfs" and {"rw","prjquota","nodev","nosuid"} <= set(flags.split(","))
            and root.stat().st_dev != Path("/").stat().st_dev, "expected dedicated XFS project-quota mount")

    def quota(command):
        return run("xfs_quota", "-x", "-c", command, root)

    require("Enforcement: ON" in quota("state -p"), "project quota enforcement disabled")
    pool = root / "members"
    pool.mkdir(mode=0o711, exist_ok=True)
    trusted_directory(pool)
    with (pool / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        claimed = set()
        committed_bytes, committed_memory = size, memory
        for sibling in pool.iterdir():
            if sibling.name in (".lock", owner):
                continue
            trusted_directory(sibling)
            previous = json.loads((sibling / "binding.json").read_text())
            pending = sibling / "resize.json"
            if pending.exists():
                previous = json.loads(pending.read_text())["target"]
            require(previous["uuid"] == uuid and previous["owner"] == sibling.name,
                    "pool membership changed")
            require(not claimed.intersection(previous["cpus"]), "existing CPU overlap")
            claimed.update(previous["cpus"])
            committed_bytes += previous["bytes"]
            committed_memory += previous["memory"]
        require(not claimed.intersection(cpus), "requested CPUs reserved by another member")
        mem_total = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
        space = os.statvfs(root)
        total = space.f_blocks * space.f_frsize
        require(committed_memory <= mem_total - max(1024**3, mem_total // 10),
                "insufficient memory after host reserve")
        require(committed_bytes <= total - max(5 * 1024**3, total // 10),
                "insufficient storage after host reserve")
        name = "prx" + owner[:24]
        base = pool / owner
        record = base / "binding.json"
        fresh = not base.exists()
        require(not existing_only or not fresh, "start requires an existing binding")
        if fresh:
            require(size <= space.f_bavail * space.f_frsize, "insufficient free storage")
            require(not os.path.lexists(base), "unexpected member directory")
            try:
                pwd.getpwnam(name)
            except KeyError:
                pass
            else:
                raise SystemExit("account exists without matching binding")
            run("useradd", "--create-home", "--user-group", "--shell", "/usr/sbin/nologin",
                "--password", "!", name)
        entry = pwd.getpwnam(name)
        require(entry.pw_uid >= 1000 and entry.pw_shell == "/usr/sbin/nologin"
                and run("id", "-G", name) == str(entry.pw_gid), "unexpected account privileges")
        project = 1000000 + entry.pw_uid
        binding = dict(owner=owner, account=name, uid=entry.pw_uid, gid=entry.pw_gid,
                       subuid=subordinate("/etc/subuid",name), subgid=subordinate("/etc/subgid",name),
                       project=project, uuid=uuid, bytes=size, cpus=sorted(cpus), memory=memory, pids=pids)
        volume = base / "data"
        if fresh:
            require(not quota(f"quota -p -b -N -v {project}"), "project ID already used")
            base.mkdir(mode=0o711)
            volume.mkdir(mode=0o700)
            quota(f"project -s -p {volume} {project}")
            quota(f"limit -p bhard={size//1024}k ihard={size//4096} {project}")
        else:
            trusted_directory(base)
            require(record.is_file() and not record.is_symlink(), "missing binding")
            current = json.loads(record.read_text())
        trusted_directory(volume)
        stats = run("xfs_io", "-r", "-c", "stat", volume).splitlines()
        require(f"fsxattr.projid = {project}" in stats and any(
            line.startswith("fsxattr.xflags") and "P" in line for line in stats), "project inheritance lost")
        result = quota(f"quota -p -b -N -v {project}").split()
        require(len(result) >= 5 and int(result[3]) * 1024 == size, "hard quota mismatch")
        inodes = quota(f"quota -p -i -N -v {project}").split()
        require(len(inodes) >= 5 and int(inodes[3]) == size // 4096, "inode quota mismatch")
        for sub in ("home", "workspaces", "runtime"):
            path = volume / sub
            if fresh:
                path.mkdir(mode=0o700)
                os.chown(path, entry.pw_uid, entry.pw_gid)
            info = path.lstat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == entry.pw_uid
                    and info.st_dev == volume.stat().st_dev, "invalid personal directory")
            fsinfo = os.statvfs(path)
            require(0 < fsinfo.f_blocks * fsinfo.f_frsize <= size, "filesystem exceeds entitlement")
        if fresh:
            os.chown(volume, 0, entry.pw_gid)
            volume.chmod(0o750)
            with record.open("x") as output:
                os.fchmod(output.fileno(), 0o600)
                json.dump(binding, output, sort_keys=True)
                output.flush()
                os.fsync(output.fileno())
        require(volume.stat().st_gid == entry.pw_gid and stat.S_IMODE(volume.stat().st_mode) == 0o750,
                "unexpected volume permissions")
        if not fresh and (current != binding or (base / "resize.json").exists()):
            resize(base, current, binding, worker)
        else:
            limit_account(entry.pw_uid, cpus, memory, pids)
        run("loginctl", "enable-linger", name)
        if worker.runtime:
            activate_worker(base, binding, worker.runtime, worker.image, worker.reference, worker.node_uid, existing_only)
        print(json.dumps(binding, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("uuid")
    parser.add_argument("owner_digest")
    parser.add_argument("volume_bytes", type=int)
    parser.add_argument("--cpus", type=cpu_set, required=True)
    parser.add_argument("--memory-bytes", type=int, required=True)
    parser.add_argument("--pids", type=int, required=True)
    parser.add_argument("--existing-only", action="store_true")
    parser.add_argument("--create-fence", type=int, default=0)
    parser.add_argument("--create-issued", type=int, default=0)
    parser.add_argument("--create-expires", type=int, default=0)
    parser.add_argument("--runtime")
    parser.add_argument("--image", default="")
    parser.add_argument("--reference", default="")
    parser.add_argument("--node-uid", type=int, default=0)
    args = parser.parse_args()
    os.umask(0o022)
    try:
        provision(args.root, args.uuid, args.owner_digest, args.volume_bytes, args.cpus, args.memory_bytes, args.pids, args.existing_only, args)
    except subprocess.CalledProcessError as exc:
        raise SystemExit(exc.output) from exc
