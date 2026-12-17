"""Member storage drift tests. No containers or elevated privileges required."""
import runpy
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


worker = runpy.run_path(str(Path(__file__).resolve().parents[1] / "deploy/member-worker.py"))
verify = worker["verify_mount_table"]
binds = worker["verify_bindings"]
scratch = worker["SCRATCH"]
mounts = {"/home/praxis": "/data/home", "/workspaces": "/data/workspaces",
          "/var/lib/praxis": "/data/runtime"}
protected = {worker["TRUST_PATH"]: worker["TRUST_SOURCE"], worker["PROXY_DIR"]: "/run/bridge"}


def entry(path, kind, opts, suffix=""):
    return f"1 0 0:1 / {path} {opts} - {kind} none rw{suffix}"


class MemberMounts(unittest.TestCase):
    def setUp(self):
        self.table = {"/": entry("/", "overlay", "ro")}
        for path in mounts:
            self.table[path] = entry(path, "xfs", "rw,nodev,nosuid")
        for path in protected:
            self.table[path] = entry(path, "tmpfs", "ro")
        for path, (size, _) in {**scratch, "/dev/shm": (64, "")}.items():
            self.table[path] = entry(path, "tmpfs", "rw,nodev,nosuid,noexec", f",size={size*1024}k")
        self.inspect = {
            "Mounts": [dict(Type="bind", Source=v, Destination=k, Propagation="rprivate",
                            RW=k in mounts, Options=["bind"]) for k, v in {**mounts, **protected}.items()],
            "HostConfig": {"Tmpfs": {k: f"rw,nosuid,nodev,noexec,size={v}m,mode={mode}"
                                     for k, (v, mode) in scratch.items()}},
        }

    def test_kernel_mounts(self):
        verify(self.table.values(), mounts, protected)
        for path in self.table:
            with self.subTest(path=path):
                remaining = [v for k, v in self.table.items() if k != path]
                with self.assertRaises(SystemExit):
                    verify(remaining, mounts, protected)
                with self.assertRaises(SystemExit):
                    verify([*self.table.values(), self.table[path]], mounts, protected)
        for extra in [entry("/workspaces/nested", "xfs", "rw"), entry("/home/praxis/nested", "ext4", "ro"),
                      entry("/extra", "tmpfs", "rw"),
                      entry("/dev/unsafe", "devtmpfs", "rw")]:
            with self.assertRaises(SystemExit):
                verify([*self.table.values(), extra], mounts, protected)

    def test_drift(self):
        for path, before, after in [("/", " ro ", " rw "), (worker["PROXY_DIR"], " ro ", " rw "),
                                    ("/tmp", "noexec", "exec"), ("/var/tmp", "65536k", "131072k"),
                                    ("/workspaces", "xfs", "ext4"), ("/home/praxis", "nodev", "dev")]:
            with self.subTest(path=path), self.assertRaises(SystemExit):
                verify({**self.table, path: self.table[path].replace(before, after)}.values(), mounts, protected)

    def test_bind_sources_and_flags(self):
        binds(self.inspect, mounts, protected)
        for field, value in [("Source", "/other"), ("RW", False), ("Options", ["rbind"]),
                             ("Propagation", "shared"), ("Type", "volume")]:
            with self.subTest(field=field), patch.dict(self.inspect["Mounts"][0], {field: value}):
                with self.assertRaises(SystemExit):
                    binds(self.inspect, mounts, protected)
        self.inspect["HostConfig"]["Tmpfs"]["/unknown"] = "rw"
        with self.assertRaises(SystemExit):
            binds(self.inspect, mounts, protected)

    def test_equal_size_different_project_or_missing_inheritance(self):
        with tempfile.TemporaryDirectory() as directory:
            info = Path(directory).stat()
            project = 1000000 + info.st_uid
            manifest = dict(uid=info.st_uid, project=project, bytes=64 << 20)
            with patch("os.fstatvfs") as statfs, patch("fcntl.ioctl") as ioctl:
                statfs.return_value.configure_mock(f_blocks=16384, f_files=16384, f_frsize=4096,
                                                  f_bavail=1, f_favail=1)
                ioctl.return_value = struct.pack("=IIIII8x", 512, 0, 0, project, 0)
                worker["verify_volume"](directory, manifest, info.st_dev, True)
                statfs.return_value.f_bavail = 0
                worker["verify_volume"](directory, manifest, info.st_dev, False)
                with self.assertRaises(SystemExit):
                    worker["verify_volume"](directory, manifest, info.st_dev, True)
                for flags, actual in [(512, project + 1), (0, project)]:
                    ioctl.return_value = struct.pack("=IIIII8x", flags, 0, 0, actual, 0)
                    with self.assertRaises(SystemExit):
                        worker["verify_volume"](directory, manifest, info.st_dev, False)


if __name__ == "__main__":
    unittest.main()
