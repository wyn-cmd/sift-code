#!/usr/bin/env python3
"""Extract an OCI image layout into a root filesystem directory (no root needed)."""
import json
import os
import shutil
import sys
import tarfile
from pathlib import Path


def blob_path(layout: Path, digest: str) -> Path:
    alg, _, hexd = digest.partition(":")
    return layout / "blobs" / alg / hexd


def extract_layer(layer: Path, root: Path):
    with tarfile.open(layer, "r:*") as tf:
        names = tf.getnames()
    for name in names:
        base = os.path.basename(name.rstrip("/"))
        parent = root / os.path.dirname(name)
        if base == ".wh..wh..opq":
            if parent.is_dir():
                for child in parent.iterdir():
                    if child.is_dir() and not child.is_symlink():
                        shutil.rmtree(child)
                    else:
                        child.unlink(missing_ok=True)
        elif base.startswith(".wh."):
            target = parent / base[len(".wh."):]
            if target.is_dir() and not target.is_symlink():
                shutil.rmtree(target)
            else:
                target.unlink(missing_ok=True)
    with tarfile.open(layer, "r:*") as tf:
        for m in tf.getmembers():
            base = os.path.basename(m.name.rstrip("/"))
            if base.startswith(".wh."):
                continue
            dest = root / m.name.lstrip("/")
            if m.isdir():
                dest.mkdir(parents=True, exist_ok=True)
                os.chmod(dest, (m.mode & 0o7777) & ~0o6000)
            elif m.issym():
                dest.parent.mkdir(parents=True, exist_ok=True)
                if dest.exists() or dest.is_symlink():
                    dest.unlink()
                os.symlink(m.linkname, dest)
            elif m.islnk():
                src = root / m.linkname.lstrip("/")
                dest.parent.mkdir(parents=True, exist_ok=True)
                if dest.exists() or dest.is_symlink():
                    dest.unlink()
                try:
                    os.link(src, dest)
                except OSError:
                    shutil.copy2(src, dest, follow_symlinks=False)
            elif m.isfile():
                dest.parent.mkdir(parents=True, exist_ok=True)
                if dest.exists() or dest.is_symlink():
                    dest.unlink()
                f = tf.extractfile(m)
                if f is None:
                    continue
                with open(dest, "wb") as out:
                    shutil.copyfileobj(f, out)
                os.chmod(dest, (m.mode & 0o7777) & ~0o6000)
                os.utime(dest, (m.mtime, m.mtime))


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: extract_oci.py <oci-layout-dir> <rootfs-dir>")
    layout = Path(sys.argv[1])
    root = Path(sys.argv[2])
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)
    index = json.loads((layout / "index.json").read_text())
    manifests = index.get("manifests") or []
    if not manifests:
        raise SystemExit("no manifests in index.json")
    manifest = json.loads(blob_path(layout, manifests[0]["digest"]).read_text())
    for layer in manifest["layers"]:
        extract_layer(blob_path(layout, layer["digest"]), root)
    print(f"extracted {len(manifest['layers'])} layers into {root}")


if __name__ == "__main__":
    main()
