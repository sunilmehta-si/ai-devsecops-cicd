#!/usr/bin/env python3
"""Create and verify a SHA-256 manifest for a model directory.

The manifest is what gets signed in CI (cosign sign-blob / OpenSSF model-signing), so a deploy can
prove the weights it loads are byte-identical to the ones that were scanned and approved.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys

UNSAFE_SUFFIXES = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib"}


def digest(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def files_in(root: pathlib.Path) -> list[pathlib.Path]:
    return sorted(p for p in root.rglob("*") if p.is_file() and p != root / "MANIFEST.json")


def linked_directories(root: pathlib.Path) -> list[str]:
    """Links to directories. A loader opens the files behind one, but rglob does not go into it, so they have no hash."""
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_symlink() and p.is_dir())


def create(root: pathlib.Path) -> dict:
    linked = linked_directories(root)
    if linked:
        raise ValueError(f"linked directories refused, their files would not be covered: {', '.join(linked)}")
    unsafe = [p.name for p in files_in(root) if p.suffix.lower() in UNSAFE_SUFFIXES]
    if unsafe:
        raise ValueError(f"unsafe serialization formats refused: {', '.join(unsafe)}")
    files = {str(p.relative_to(root)): digest(p) for p in files_in(root)}
    if not files:  # a failed download; a manifest of nothing would verify
        raise ValueError(f"{root} holds no files")
    return {"version": 1, "files": files}


def verify(root: pathlib.Path, manifest: dict) -> list[str]:
    expected = manifest.get("files") if isinstance(manifest, dict) else None
    if not isinstance(expected, dict):  # another file of that name, or one cut short
        raise ValueError("has no map of files")
    if not expected:
        raise ValueError("names no files")
    actual = {str(p.relative_to(root)): digest(p) for p in files_in(root)}
    problems = [f"modified: {n}" for n in expected if n in actual and actual[n] != expected[n]]
    problems += [f"missing: {n}" for n in expected if n not in actual]
    problems += [f"unexpected: {n}" for n in actual if n not in expected]
    problems += [f"linked directory, not covered: {n}" for n in linked_directories(root)]
    return sorted(problems)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("create", "verify"):
        p = sub.add_parser(name)
        p.add_argument("directory", type=pathlib.Path)
    args = parser.parse_args(argv)
    manifest_path = args.directory / "MANIFEST.json"
    if not args.directory.is_dir():
        print(f"{args.directory} is not a directory", file=sys.stderr)
        return 1
    if args.cmd == "create":
        try:
            manifest = json.dumps(create(args.directory), indent=2, sort_keys=True)
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return 1
        except OSError as exc:
            print(f"cannot read {exc.filename}: {exc.strerror}", file=sys.stderr)
            return 1
        try:
            manifest_path.write_text(manifest)
        except OSError as exc:
            print(f"cannot write {manifest_path}: {exc.strerror}", file=sys.stderr)
            return 1
        print(f"wrote {manifest_path}")
        return 0
    try:
        problems = verify(args.directory, json.loads(manifest_path.read_text()))
    except OSError as exc:  # the manifest, or a file of the model
        print(f"cannot read {exc.filename}: {exc.strerror}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as exc:
        print(f"{manifest_path} is not JSON: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"{manifest_path} {exc}", file=sys.stderr)
        return 1
    for problem in problems:
        print(problem, file=sys.stderr)
    print("manifest verified" if not problems else "manifest verification FAILED")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
