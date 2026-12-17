#!/bin/bash
# Build only the optional TLS smoke probe, reusing locked Node build artifacts.
# Requires the praxis-code sibling checkout and the same compiler as cargo.
set -euo pipefail
target=${1:?Linux musl target triple}
case "$target" in aarch64-unknown-linux-musl|x86_64-unknown-linux-musl) ;; *) exit 2;; esac
cd "$(dirname "$0")/.."
cargo build --locked --target "$target" --message-format=json | python3 -c '
import json, pathlib, subprocess, sys
dependencies = {}
for line in sys.stdin:
    entry = json.loads(line)
    if entry.get("reason") != "compiler-artifact":
        continue
    name = entry["target"]["name"]
    if name in ("hmac", "sha2") and not any(v in entry["package_id"] for v in ("@0.13.", "@0.11.")):
        continue
    if name not in ("base64", "serde_json", "hmac", "sha2", "tokio", "rustls", "tokio_rustls", "webpki_roots"):
        continue
    for path in entry["filenames"]:
        if path.endswith(".rlib") and sys.argv[1] in pathlib.Path(path).parts:
            dependencies[name] = path
directory = pathlib.Path(dependencies["tokio"]).parent
args = ["rustc", "--edition", "2024", "--target", sys.argv[1], "-C", "linker=rust-lld",
        "-C", "strip=symbols", "-L", f"dependency={directory}",
        "-L", "dependency=" + str(directory.parents[2] / "debug" / "deps")]
for name, path in dependencies.items():
    args.extend(["--extern", f"{name}={path}"])
subprocess.run(args + ["tests/fixtures/member-egress.rs", "-o", str(directory.parent / "member-egress")], check=True)
' "$target"
