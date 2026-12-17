"""Run as root only in the disposable Linux integration VM. No engine access."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest


class Images(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir="/var/lib")
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.source = base / "source"
        self.root = base / "published"
        self.blobs = self.source / "blobs" / "sha256"
        self.blobs.mkdir(parents=True)
        self.publish = runpy.run_path(str(scripts / "publish-public-image.py"))["publish"]
        self.publish.__globals__["IMAGE_ROOT"] = self.root
        self.check = runpy.run_path(str(scripts / "member-worker.py"))["approved_image"]
        self.check.__globals__["IMAGE_ROOT"] = self.root
        self.check.__globals__["podman"] = self.engine
        self.calls = []
        self.ref = "localhost/example:one"

        def add(media, content):
            sha = hashlib.sha256(content).hexdigest()
            (self.blobs / sha).write_bytes(content)
            return dict(mediaType="application/vnd.oci.image." + media,
                        digest="sha256:" + sha, size=len(content))

        config = add("config.v1+json", b"{}")
        layer = add("layer.v1.tar", b"test")
        self.layer = layer["digest"][7:]
        self.identifier = config["digest"][7:]
        image = dict(schemaVersion=2, mediaType="application/vnd.oci.image.manifest.v1+json",
                     layers=[layer], config=config)
        self.digest = add("manifest.v1+json", json.dumps(image).encode())["digest"]
        self.layout = self.root / self.digest[7:]
        self.manifest = dict(image=self.digest, reference=self.ref)

    def engine(self, *args, **kwargs):
        self.calls.append(args)
        if args[:2] == ("image", "exists"):
            return None
        if args[:2] == ("image", "inspect"):
            return json.dumps([dict(Id=self.identifier, Digest=self.digest)])
        self.assertEqual(args, ("pull", "--quiet", "oci:" + str(self.layout)))

    def test_corrupt_source_never_visible(self):
        (self.blobs / self.layer).write_bytes(b"oops")
        with self.assertRaisesRegex(SystemExit, "corrupt image"):
            self.publish(self.source, self.ref, self.digest)
        self.assertFalse(self.layout.exists())

    def test_unrelated_blobs_excluded_and_source_bound(self):
        (self.blobs / "private").write_bytes(b"excluded")
        self.publish(self.source, self.ref, self.digest)
        self.publish(self.source, self.ref, self.digest)
        self.assertFalse((self.layout / "blobs/sha256/private").exists())
        with self.assertRaisesRegex(SystemExit, "unapproved image source"):
            self.check(dict(self.manifest, reference="localhost/example:two"), True)
        self.assertFalse(self.calls)
        self.assertEqual(self.check(self.manifest, True), self.identifier)

    def test_tampered_public_layer_cannot_import(self):
        self.publish(self.source, self.ref, self.digest)
        path = self.layout / "blobs/sha256" / self.layer
        path.write_bytes(b"oops")
        with self.assertRaisesRegex(SystemExit, "checksum"):
            self.check(self.manifest, True)
        path.unlink()
        path.symlink_to(self.blobs / self.layer)
        with self.assertRaisesRegex(SystemExit, "unsafe image source"):
            self.check(self.manifest, True)
        self.assertTrue(all(args[:2] == ("image", "exists") for args in self.calls))

    def test_removed_source_blocks_start(self):
        self.publish(self.source, self.ref, self.digest)
        self.layout.rename(self.root / "withdrawn")
        with self.assertRaises(FileNotFoundError):
            self.check(self.manifest, False)
        self.assertFalse(self.calls)


if __name__ == "__main__":
    if os.getuid() != 0 or os.environ.get("PRAXIS_DISPOSABLE_VM") != "yes":
        raise SystemExit("requires disposable VM")
    scripts = Path(sys.argv.pop(1)).resolve()
    unittest.main(verbosity=2)
