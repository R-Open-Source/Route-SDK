# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

"""Verify signed release assets and make sure the C installer rejects damaged files."""

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check(assets):
    with tempfile.TemporaryDirectory() as work:
        temp = Path(work)
        shutil.copytree(ROOT / "release", temp / "release")
        (temp / "scripts").mkdir()
        fetch = temp / "scripts/fetch.py"
        shutil.copyfile(ROOT / "scripts/fetch.py", fetch)
        index = temp / "release/manifest.json"
        original = index.read_bytes()
        targets = json.loads(original)["targets"]

        def run(target, source, ok):
            p = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    fetch,
                    target,
                    "--offline-dir",
                    source,
                    "--out",
                    temp / "dist",
                ],
                capture_output=True,
                check=False,
                text=True,
                timeout=30,
            )
            if (p.returncode == 0) != ok:
                raise AssertionError((target, p.returncode, p.stderr))
            if ok:
                library = Path(p.stdout.strip())
                got = hashlib.sha256(library.read_bytes()).hexdigest()
                if got != targets[target]["sha256"]:
                    raise AssertionError(target + " library mismatch")
                print("Verified " + target)
                return library

        for target in targets:
            run(target, assets, True)
        target = next(iter(targets))
        library = run(target, assets, True)
        before = library.read_bytes()
        run("unknown-target", assets, False)
        run(target, temp, False)
        name = f"route-{target}.gz"
        bad = bytearray((assets / name).read_bytes())
        bad[len(bad) // 2] ^= 1
        (temp / name).write_bytes(bad)
        run(target, temp, False)
        (temp / name).write_bytes(bad[:-1])
        run(target, temp, False)
        index.write_bytes(original + b" ")
        run(target, assets, False)
        if library.read_bytes() != before:
            raise AssertionError("invalid update replaced a valid library")
        print("Unknown, missing, changed, truncated and unsigned inputs rejected")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "assets", type=Path, help="directory containing the signed .gz assets"
    )
    check(parser.parse_args().assets)
