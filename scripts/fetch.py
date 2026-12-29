# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

"""Download the exact signed Route v1 library for a C/C++ application."""

import argparse
import gzip
import hashlib
import io
import json
import os
import subprocess
import tempfile
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
VERSION = "1.0.0-pre.1"
BASE = "https://github.com/R-Open-Source/Route-SDK/releases/download"


class SecureRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).scheme != "https":
            raise ValueError("expected a secure download redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def verified_index():
    release = ROOT / "release"
    public = bytes.fromhex((release / "ed25519.pub").read_text("ascii"))
    manifest = (release / "manifest.json").read_bytes()
    signature = (release / "manifest.sig").read_bytes()
    if len(public) != 32 or len(signature) != 64:
        raise ValueError("unexpected Ed25519 key or signature length")
    with tempfile.TemporaryDirectory() as temp:
        key = Path(temp) / "key.der"
        body = Path(temp) / "manifest"
        sig = Path(temp) / "signature"
        key.write_bytes(bytes.fromhex("302a300506032b6570032100") + public)
        body.write_bytes(manifest)
        sig.write_bytes(signature)
        subprocess.run(
            [
                os.environ.get("OPENSSL", "openssl"),
                "pkeyutl",
                "-verify",
                "-rawin",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                key,
                "-in",
                body,
                "-sigfile",
                sig,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
    index = json.loads(manifest)
    if index["abi"] != 0x10000 or index["version"] != VERSION:
        raise ValueError("unexpected SDK version or ABI")
    return index["targets"]


def verified(stream, size, digest, limit):
    if not 0 < size <= limit:
        raise ValueError("unexpected asset size")
    data = stream.read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Route SDK size or SHA-256 mismatch")
    return data


def install(args):
    targets = verified_index()
    if args.target not in targets:
        raise ValueError("choose one of " + ", ".join(targets))
    entry = targets[args.target]
    filename = f"route-{args.target}.gz"
    if args.offline_dir is not None:
        source = (args.offline_dir / filename).open("rb")
    else:
        opener = urllib.request.build_opener(SecureRedirect())
        source = opener.open(f"{BASE}/v{VERSION}/{filename}", timeout=90)
    with source:
        compressed = verified(
            source, entry["gzip_size"], entry["gzip_sha256"], 48 << 20
        )
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
        library = verified(stream, entry["size"], entry["sha256"], 128 << 20)
    if not library.startswith(b"!<arch>\n"):
        raise ValueError("expected a static library")
    dest = args.out / args.target
    dest.mkdir(parents=True, exist_ok=True)
    path = dest / ("route.lib" if args.target.endswith("-msvc") else "libroute.a")
    with tempfile.TemporaryDirectory(dir=dest) as temp:
        new = Path(temp) / path.name
        new.write_bytes(library)
        new.replace(path)
    print(path)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "target", help="Rust target triple, for example aarch64-apple-darwin"
    )
    p.add_argument("--out", type=Path, default=ROOT / "dist")
    p.add_argument(
        "--offline-dir", type=Path, help="directory with downloaded .gz assets"
    )
    args = p.parse_args()
    try:
        install(args)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as err:
        p.exit(1, f"Route SDK verification or download failed. {err}\n")


if __name__ == "__main__":
    main()
