#!/usr/bin/python3 -I
"""Publish one reviewed, public, single-platform OCI layout from trusted local staging."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile


IMAGE_ROOT = Path("/var/lib/praxis-public-images")


def require(ok, reason):
    if not ok:
        raise SystemExit(reason)


def publish(source, reference, digest):
    require(os.geteuid() == 0, "run as host administrator")
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
            and re.fullmatch(r"[a-z0-9][a-z0-9._:/-]{0,254}", reference), "bad approval")
    os.umask(0o022)
    root = IMAGE_ROOT
    root.mkdir(mode=0o755, exist_ok=True)
    blobs = source / "blobs" / "sha256"
    for directory in [*reversed(blobs.parents), blobs, root]:
        info = directory.lstat()
        require(directory.is_dir() and not directory.is_symlink() and info.st_uid == 0
                and not info.st_mode & 0o022, "use a protected administrator staging directory")
    target = root / digest[7:]
    with (root / ".publication.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if target.exists():
            current = json.loads((target / "index.json").read_bytes())["manifests"][0]
            require(current["annotations"]["org.opencontainers.image.ref.name"] == reference,
                    "digest already published under another name")
            return
        stage = Path(tempfile.mkdtemp(dir=root))
        try:
            dest = stage / "blobs" / "sha256"
            dest.mkdir(parents=True)

            def copy_blob(value):
                require(re.fullmatch(r"sha256:[0-9a-f]{64}", value), "invalid blob")
                path = blobs / value[7:]
                require(path.is_file() and not path.is_symlink() and path.stat().st_uid == 0
                        and not path.stat().st_mode & 0o022, "unsafe blob")
                out = dest / path.name
                if not out.exists():
                    sha = hashlib.sha256()
                    with path.open("rb") as src, out.open("xb") as dst:
                        for chunk in iter(lambda: src.read(1024 * 1024), b""):
                            sha.update(chunk)
                            dst.write(chunk)
                    require(sha.hexdigest() == path.name, "corrupt image")
                return out

            manifest = copy_blob(digest)
            require(manifest.stat().st_size <= 1048576, "oversized manifest")
            image = json.loads(manifest.read_bytes())
            media = "application/vnd.oci.image.manifest.v1+json"
            require(image["schemaVersion"] == 2 and image["mediaType"] == media, "expected OCI manifest")
            require(image["config"]["mediaType"] == "application/vnd.oci.image.config.v1+json"
                    and image["config"]["size"] <= 4 * 1024 * 1024, "unsupported OCI config")
            for layer in image["layers"]:
                require(layer["mediaType"] in ("application/vnd.oci.image.layer.v1.tar",
                                               "application/vnd.oci.image.layer.v1.tar+gzip",
                                               "application/vnd.oci.image.layer.v1.tar+zstd"), "unsupported layer")
            for item in [image["config"], *image["layers"]]:
                require(not item.get("urls") and "data" not in item
                        and copy_blob(item["digest"]).stat().st_size == item["size"], "invalid descriptor")
            entry = dict(mediaType=media, digest=digest, size=manifest.stat().st_size,
                         annotations={"org.opencontainers.image.ref.name": reference})
            (stage / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
            (stage / "index.json").write_text(json.dumps(dict(schemaVersion=2, manifests=[entry])))
            stage.chmod(0o755)
            stage.rename(target)
        finally:
            if stage.exists():
                shutil.rmtree(stage)


if __name__ == "__main__":
    require(len(sys.argv) == 4, "usage: publish-public-image.py <trusted-layout> <reference> <approved-sha256>")
    publish(Path(sys.argv[1]).absolute(), sys.argv[2], sys.argv[3])
