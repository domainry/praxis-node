#!/usr/bin/python3 -I
"""One fixed lifecycle operation, run by systemd as the assigned unprivileged user."""
import fcntl
import hashlib
import hmac
import time
import json
import os
import re
import stat
import struct
import subprocess
import sys
from pathlib import Path


def require(ok, reason):
    if not ok:
        raise SystemExit(reason)


def podman(*arguments, missing=False):
    result = subprocess.run(["/usr/bin/podman", "--runtime=crun", *arguments],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True)
    if missing and result.returncode == 1:
        return None
    require(result.returncode == 0, "member Podman operation failed")
    return result.stdout.strip()


# Only public, administrator-published OCI layouts are shared. The containers
# store and unpacked layers stay private to the assigned rootless account.
IMAGE_ROOT = Path("/var/lib/praxis-public-images")


def protected(path, directory=False):
    meta = path.lstat()
    require(meta.st_uid == 0 and not meta.st_mode & 0o022 and
            (stat.S_ISDIR(meta.st_mode) if directory else
             stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1), "unsafe image source")
    return meta.st_size


def approved_image(manifest, import_missing):
    digest = manifest["image"]
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest), "bad pinned image")
    layout = IMAGE_ROOT / digest[7:]
    blobs = layout / "blobs" / "sha256"
    for directory in [*reversed(blobs.parents), blobs]:
        protected(directory, directory=True)

    def metadata(name):
        path = layout / name
        require(protected(path) <= 65536, "oversized OCI metadata")
        return json.loads(path.read_bytes())

    require(metadata("oci-layout") == {"imageLayoutVersion": "1.0.0"}, "bad OCI layout")
    index = metadata("index.json")
    require(index["schemaVersion"] == 2 and len(index["manifests"]) == 1, "ambiguous image")
    entry = index["manifests"][0]
    require(entry["mediaType"] == "application/vnd.oci.image.manifest.v1+json"
            and entry["digest"] == digest and not entry.get("urls")
            and entry["annotations"]["org.opencontainers.image.ref.name"] == manifest["reference"],
            "unapproved image source")

    def blob(desc, verify_hash):
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", desc["digest"]) and not desc.get("urls")
                and "data" not in desc, "invalid OCI blob")
        path = blobs / desc["digest"][7:]
        require(protected(path) == desc["size"], "unexpected blob size")
        if verify_hash:
            with path.open("rb") as stream:
                sha = hashlib.sha256()
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    sha.update(chunk)
                require(sha.hexdigest() == path.name, "image checksum mismatch")
        return path

    require(entry["size"] <= 1048576, "oversized manifest")
    image = json.loads(blob(entry, True).read_bytes())
    require(image["schemaVersion"] == 2 and image["config"]["mediaType"] ==
            "application/vnd.oci.image.config.v1+json", "invalid OCI manifest")
    blob(image["config"], True)
    image_id = image["config"]["digest"][7:]
    missing = podman("image", "exists", image_id, missing=True) is None
    require(import_missing or not missing, "missing assigned image")
    for layer in image["layers"]:
        require(layer["mediaType"] in ("application/vnd.oci.image.layer.v1.tar",
                                       "application/vnd.oci.image.layer.v1.tar+gzip",
                                       "application/vnd.oci.image.layer.v1.tar+zstd"), "unsupported layer")
        blob(layer, missing)
    if missing:
        podman("pull", "--quiet", "oci:" + str(layout))
    local = json.loads(podman("image", "inspect", image_id))[0]
    require(local["Id"] == image_id and local["Digest"] == digest, "unapproved local image")
    return image_id


TRUST_SOURCE = "/etc/praxis-runtime/admission-trust-bundle.json"
TRUST_PATH = "/run/praxis/admission-trust-bundle.json"
TRUST_ENV = "PRAXIS_ADMISSION_TRUST_BUNDLE_FILE=" + TRUST_PATH


PROXY_DIR = "/run/praxis-egress"
PROXY_ENV = ["HTTPS_PROXY=http://127.0.0.1:32100", "https_proxy=http://127.0.0.1:32100",
             "NO_PROXY=127.0.0.1,localhost", "no_proxy=127.0.0.1,localhost"]


# MiB. Pages are charged to the member's memory cgroup, not to its XFS volume.
SCRATCH = {"/tmp": (256, "1777"), "/var/tmp": (64, "1777"),
           "/run": (16, "0755"), "/run/praxis-runtime/state": (64, "0700")}
SHM_MIB = 64
KERNEL_MOUNTS = {"/proc": "proc", "/dev": "tmpfs", "/dev/pts": "devpts",
                 "/dev/mqueue": "mqueue"}
DEVICES = {"null", "zero", "full", "tty", "random", "urandom"}


def verify_volume(path, manifest, device, require_space):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        meta = os.fstat(fd)
        fs = os.fstatvfs(fd)
        # Linux FS_IOC_FSGETXATTR, struct fsxattr, FS_XFLAG_PROJINHERIT.
        flags, _, _, project, _ = struct.unpack("=IIIII8x", fcntl.ioctl(fd, 0x801c581f, bytes(28)))
        require(meta.st_uid == manifest["uid"] and meta.st_dev == device
                and flags & 0x200 and project == manifest["project"] == 1000000 + meta.st_uid
                and fs.f_blocks * fs.f_frsize == manifest["bytes"]
                and fs.f_files == manifest["bytes"] // 4096, "member project or quota drift")
        if require_space:
            require(fs.f_bavail > 0 and fs.f_favail > 0, "member volume full")
    finally:
        os.close(fd)


def verify_mount_table(lines, mounts, protected):
    expected = {"/", *mounts, *protected, *SCRATCH, "/dev/shm"}
    seen = set()
    for line in lines:
        left, right = line.split(" - ", 1)
        _, _, _, root, path, options, *_ = left.split()
        kind, _, super_options = right.split()
        opts = set(options.split(","))
        require(path not in seen, "stacked member mount")
        seen.add(path)
        if path in mounts:
            require(kind == "xfs" and {"rw", "nodev", "nosuid"} <= opts,
                    "unsafe personal mount")
        elif path in protected or path == "/":
            require("ro" in opts, "writable protected mount")
        elif path in SCRATCH or path == "/dev/shm":
            size = SHM_MIB if path == "/dev/shm" else SCRATCH[path][0]
            require(root == "/" and kind == "tmpfs"
                    and {"rw", "noexec", "nodev", "nosuid"} <= opts
                    and f"size={size * 1024}k" in super_options.split(","),
                    "member temporary mount drift")
        elif any(path.startswith(parent + "/") for parent in (*mounts, *protected)):
            raise SystemExit("unexpected nested member mount")
        elif "rw" in opts:
            if kind == "devtmpfs":
                require(root[1:] in DEVICES and path == "/dev" + root, "unexpected member device")
            else:
                require(root == "/" and KERNEL_MOUNTS.get(path) == kind,
                        "unexpected writable mount")
    require(expected <= seen, "missing member mount")


def verify_bindings(container, mounts, protected):
    expected = {**mounts, **protected}
    binds = container["Mounts"]
    require(len(binds) == len(expected) and {m["Destination"] for m in binds} == set(expected),
            "unexpected member mounts")
    for m in binds:
        path = m["Destination"]
        require(m["Type"] == "bind" and m["Source"] == expected[path]
                and m["RW"] is (path in mounts) and m["Propagation"] == "rprivate"
                and "bind" in m["Options"] and "rbind" not in m["Options"],
                "unsafe member bind")
    tmpfs = container["HostConfig"]["Tmpfs"]
    require(set(tmpfs) == set(SCRATCH), "unexpected temporary mounts")
    for path, (size, mode) in SCRATCH.items():
        required = {"rw", "noexec", "nodev", "nosuid", f"size={size}m", f"mode={mode}"}
        require(required <= set(tmpfs[path].split(",")), "unsafe temporary mount")


def verify(container, manifest, mounts, protected):
    config = container["Config"]
    host = container["HostConfig"]
    require(config["Labels"]["io.praxis.assignment"] == manifest["assignment"]
            and config["User"] == "10001:10001" and host["ReadonlyRootfs"]
            and host["NetworkMode"] == "none" and not host["Privileged"]
            and container["ImageDigest"] == manifest["image"], "container isolation drift")
    require(all(v in config["Env"] for v in [TRUST_ENV, *PROXY_ENV])
            and host["ShmSize"] == SHM_MIB << 20
            and host["IpcMode"] == host["PidMode"] == "private"
            and not host["Devices"] and not host["CapAdd"]
            and host["LogConfig"]["Type"] == "none", "unsafe member host settings")
    verify_bindings(container, mounts, protected)


def verify_running(container, manifest, mounts, protected):
    pid = int(container["State"]["Pid"])
    require(pid > 1, "missing process")
    proc = Path("/proc") / str(pid)
    status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
    require(status["Uid"].split() == [str(manifest["uid"])] * 4
            and status["Gid"].split() == [str(manifest["gid"])] * 4
            and int(status["NoNewPrivs"]) == 1 and int(status["Seccomp"]) == 2
            and all(int(status[key], 16) == 0 for key in
                    ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")),
            "wrong process identity or sandbox")
    for namespace in ("ipc", "pid", "net", "mnt", "user", "uts"):
        require(not os.path.samefile(proc / "ns" / namespace, Path("/proc/self/ns") / namespace),
                "shared host namespace")
    with (proc / "mountinfo").open() as lines:
        verify_mount_table(lines, mounts, protected)
    for target, source in {**mounts, **protected}.items():
        require(os.path.samefile(proc / "root" / target.lstrip("/"), source), "member bind source drift")
        if target in mounts:
            verify_volume(source, manifest, Path(source).parent.stat().st_dev, False)
    relative = (proc / "cgroup").read_text().strip().removeprefix("0::/")
    parent = f'user.slice/user-{manifest["uid"]}.slice/'
    require(relative.startswith(parent) and ".." not in relative.split("/"), "wrong cgroup")
    group = Path("/sys/fs/cgroup") / relative
    def read(key):
        return (group / key).read_text().strip()
    quota, period = map(int, read("cpu.max").split())
    require(period > 0 and quota == period * len(manifest["cpus"]), "CPU quota drift")
    if (group / "cpu.max.burst").exists():
        require(read("cpu.max.burst") == "0", "CPU burst enabled")
    cpus = set()
    for part in read("cpuset.cpus.effective").split(","):
        start, _, end = part.partition("-")
        cpus.update(range(int(start), int(end or start) + 1))
    require(sorted(cpus) == manifest["cpus"], "CPU assignment drift")
    require(int(read("memory.max")) == manifest["memory"] and read("memory.swap.max") == "0"
            and int(read("pids.max")) == manifest["pids"], "memory or process quota drift")


def validate_bootstrap(payload, manifest, permit):
    try:
        contract = json.loads(payload)
        identity = contract["identity"]
        encoded = json.dumps(identity, ensure_ascii=False, separators=(",", ":")).encode()
        owner = hashlib.sha256(contract["runtimeOwnerKey"].encode()).hexdigest()
        require(set(contract) == {"version", "runtimeId", "runtimeOwnerKey", "identity", "accessSecret"}
                and contract["runtimeId"] == manifest["runtime"] and owner == manifest["owner"]
                and re.fullmatch(r"[A-Za-z0-9_-]{43}", contract["accessSecret"])
                and hmac.compare_digest(permit["identityHash"], hashlib.sha256(encoded).hexdigest())
                and identity["expiresAt"] > time.time_ns() // 1000000,
                "invalid Runtime bootstrap binding")
    except (ValueError, KeyError, AttributeError, TypeError, RecursionError):
        raise SystemExit("invalid Runtime bootstrap") from None


# Fixed in-container operations. Only stdin contains the one-time secret.
# A receipt confirms consumption, never application readiness.
_RECEIPT = """
p=/tmp/praxis-runtime-bootstrap
test ! -e "$p" && test ! -L "$p" && test -f "$p-consumed" && test ! -L "$p-consumed" &&
test "$(stat -c %u:%h:%s "$p-consumed")" = 10001:1:8 && test "$(cat "$p-consumed")" = consumed
"""
_DELIVER = """
set -eu
umask 077
p=/tmp/praxis-runtime-bootstrap
test "$(id -u)" = 10001
test "$(stat -c %a:%u:%g /run/praxis-runtime/state)" = 700:10001:10001
test -S /run/praxis-egress/proxy.sock
test ! -w /run/praxis-egress
awk '$2 == "/tmp" && $3 == "tmpfs" { ok=1 } END { exit !ok }' /proc/mounts
for file in "$p" "$p-consumed"; do test ! -e "$file" && test ! -L "$file"; done
tmp=$(mktemp /tmp/.praxis-bootstrap.XXXXXXXX)
trap 'rm -f "$tmp"' EXIT
cat > "$tmp"
test -s "$tmp"
mv -T "$tmp" "$p"
for i in $(seq 1 140); do
    if (""" + _RECEIPT + """); then exit 0; fi
    sleep 0.2
done
exit 1
"""


def bootstrap_runtime(name, payload, fresh):
    result = subprocess.run(
        ["/usr/bin/podman", "--runtime=crun", "exec", "--interactive", "--user=10001:10001",
         name, "/bin/sh", "-c", _DELIVER if fresh else _RECEIPT],
        input=payload if fresh else b"", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        timeout=32)
    require(result.returncode == 0, "Runtime bootstrap not consumed")


def main():
    uid = os.getuid()
    base = Path(sys.argv[1])
    guard = os.open(base / "data", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    fcntl.flock(guard, fcntl.LOCK_EX)
    try:
        (base / "resize.json").lstat()
    except FileNotFoundError:
        pass
    else:
        raise SystemExit("resource change pending")
    info = (base / "launch.json").lstat()
    require(uid >= 1000 and info.st_uid == 0 and stat.S_ISREG(info.st_mode)
            and info.st_mode & 0o027 == 0, "untrusted assignment")
    manifest = json.loads((base / "launch.json").read_text())
    require(manifest["uid"] == uid and base.name == manifest["owner"], "wrong account")
    raw = sys.stdin.buffer.readline(513)
    require(len(raw) <= 512 and raw.endswith(b"\n"), "invalid request header")
    request = json.loads(raw)
    require(set(request) == {"action", "assignment", "permit"} and request["assignment"] == manifest["assignment"],
            "assignment mismatch")
    action = request["action"]
    require(action in ("create", "start", "inspect", "stop", "remove"), "unknown operation")
    payload = sys.stdin.buffer.read(65537)
    require(len(payload) <= 65536 and bool(payload) == (action == "start"), "invalid bootstrap size")
    if action in ("create", "start"):
        permit = json.loads((base / "permit.json").read_text())
        token = request["permit"]
        require(isinstance(token, str) and len(token) == 43 and permit["action"] == action
                and permit["expires"] > time.time_ns() // 1000000
                and hmac.compare_digest(permit["hash"], hashlib.sha256(token.encode()).hexdigest()),
                "invalid or expired launch authorization")
        if action == "start":
            validate_bootstrap(payload, manifest, permit)
    name = "praxis-runtime-" + manifest["runtime"]
    data = base / "data"
    mounts = {"/home/praxis": str(data / "home"), "/workspaces": str(data / "workspaces"),
              "/var/lib/praxis": str(data / "runtime")}
    protected = {TRUST_PATH: TRUST_SOURCE, PROXY_DIR: PROXY_DIR + "-" + manifest["owner"]}
    exists = podman("container", "exists", name, missing=True) is not None
    if action in ("create", "start"):
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", manifest["image"]), "bad pinned image")
        require(podman("info", "--format", "{{.Host.Security.Rootless}}") == "true",
                "rootless Podman required")
        for path in mounts.values():
            verify_volume(path, manifest, base.stat().st_dev, True)
        image_id = approved_image(manifest, action == "create" and not exists)
        require(permit["expires"] > time.time_ns() // 1000000, "expired after image verification")
    if not exists and action == "create":
        memory = str(manifest["memory"])
        flags = ["create", "--name", name, "--pull=never", "--network=none", "--read-only",
                 "--userns=keep-id:uid=10001,gid=10001", "--user=10001:10001", "--cap-drop=ALL",
                 "--http-proxy=false", "--ulimit=core=0", "--ulimit=nofile=4096:4096",
                 "--ipc=private", f"--shm-size={SHM_MIB}m",
                 "--env=XDG_CONFIG_HOME=/run/praxis-runtime/state/config",
                 "--env=XDG_DATA_HOME=/run/praxis-runtime/state/data",
                 "--security-opt=no-new-privileges=true",
                 "--security-opt=seccomp=/usr/share/containers/seccomp.json",
                 "--init", "--log-driver=none", "--image-volume=ignore", "--workdir=/workspaces",
                 "--env=" + TRUST_ENV,
                 "--env=HOME=/home/praxis", "--label=io.praxis.assignment=" + manifest["assignment"],
                 "--cpus", str(len(manifest["cpus"])), "--cpuset-cpus", ",".join(map(str, manifest["cpus"])),
                 "--memory", memory, "--memory-swap", memory, "--pids-limit", str(manifest["pids"])]
        flags.extend("--env=" + v for v in PROXY_ENV)
        for path, (size, mode) in SCRATCH.items():
            owner = ",U" if mode == "0700" else ""
            flags.append(f"--tmpfs={path}:rw,noexec,nosuid,nodev,size={size}m,mode={mode}{owner}")
        for destination, source in {**mounts, **protected}.items():
            opts = "readonly" if destination in protected else "nodev,nosuid"
            flags.extend(["--mount", f"type=bind,src={source},dst={destination},bind-nonrecursive,{opts}"])
        podman(*flags, image_id)
        exists = True
    state = "missing"
    launch = None
    if exists:
        def inspect():
            nonlocal launch
            launch = None
            container = json.loads(podman("container", "inspect", name))[0]
            try:
                verify(container, manifest, mounts, protected)
                if action in ("create", "start"):
                    require(container["Image"] == image_id, "wrong container image ID")
                if container["State"]["Running"] and action not in ("stop", "remove"):
                    verify_running(container, manifest, mounts, protected)
                    # Podman network=none has no bridge ID. Bind the receipt to
                    # the actual namespace on this boot, never to a made-up bridge.
                    proc = Path("/proc") / str(container["State"]["Pid"])
                    net = os.readlink(proc / "ns/net")
                    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
                    network = hashlib.sha256((boot + "/" + net).encode()).hexdigest()
                    launch = dict(workload=container["Id"], network=network,
                                  started=container["State"]["StartedAt"])
            except (OSError, ValueError, KeyError, TypeError, SystemExit):
                if container.get("State", {}).get("Running"):
                    podman("stop", "--time=1", name)
                raise
            return container["State"]["Status"]
        state = inspect()
        if action == "remove":
            podman("rm", "--force", name)
            state = "missing"
        elif action == "start":
            fresh = state != "running"
            try:
                if fresh:
                    podman("start", name)
                    require(inspect() == "running", "start failed")
                expected = hashlib.sha256(Path(TRUST_SOURCE).read_bytes()).hexdigest()
                require(podman("exec", name, "sha256sum", TRUST_PATH) == expected + "  " + TRUST_PATH,
                        "stale admission trust")
                validate_bootstrap(payload, manifest, permit)
                require(permit["expires"] > time.time_ns() // 1000000, "expired start permit")
                bootstrap_runtime(name, payload, fresh)
                state = inspect()
            except (OSError, ValueError, KeyError, TypeError, SystemExit, subprocess.TimeoutExpired):
                podman("stop", "--time=1", name)
                raise
        elif action == "stop" and state == "running":
            podman("stop", "--time=5", name)
            state = inspect()
    require(action != "start" or state == "running", "start failed")
    print(json.dumps(dict(uid=uid, state=state, assignment=manifest["assignment"], launch=launch)))


if __name__ == "__main__":
    main()
