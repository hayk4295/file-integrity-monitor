"""Record and compare hashes and permissions for a trusted local directory."""
import argparse
import fnmatch
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys


def snapshot(root, excludes):
    entries = {}
    for folder, dirs, files in os.walk(root, followlinks=False, onerror=lambda e: fail(e)):
        parent = Path(folder)
        for name in sorted(dirs + files):
            path = parent / name
            key = path.relative_to(root).as_posix()
            if any(fnmatch.fnmatchcase(key, pattern) for pattern in excludes):
                if name in dirs:
                    dirs.remove(name)
                continue
            meta = path.lstat()
            mode = stat.S_IMODE(meta.st_mode)
            if stat.S_ISLNK(meta.st_mode):
                if name in dirs:
                    dirs.remove(name)
                entries[key] = {"kind": "symlink", "target": os.readlink(path)}
            elif stat.S_ISDIR(meta.st_mode):
                entries[key] = {"kind": "dir", "mode": mode}
            elif stat.S_ISREG(meta.st_mode):
                with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
                    before = os.fstat(stream.fileno())
                    if not stat.S_ISREG(before.st_mode) or not os.path.samestat(meta, before):
                        raise ValueError(f"file replaced during scan: {key}")
                    digest = hashlib.sha256()
                    for block in iter(lambda: stream.read(65536), b""):
                        digest.update(block)
                    after = os.fstat(stream.fileno())
                    signature = lambda s: (s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_mode)
                    if signature(before) != signature(after):
                        raise ValueError(f"file changed during scan: {key}")
                entries[key] = {"kind": "file", "mode": mode, "sha256": digest.hexdigest()}
            else:
                if name in dirs:
                    dirs.remove(name)
                raise ValueError(f"unsupported filesystem entry: {key}")
    return entries


def fail(error):
    raise error


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate manifest key: {key}")
        result[key] = value
    return result


def load_manifest(path):
    doc = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_pairs)
    if not isinstance(doc, dict) or set(doc) != {"version", "exclude", "entries"} or type(doc["version"]) is not int or doc["version"] != 1:
        raise ValueError("unsupported manifest schema")
    excludes, entries = doc["exclude"], doc["entries"]
    if not isinstance(excludes, list) or not all(isinstance(x, str) and x for x in excludes):
        raise ValueError("invalid exclude list")
    if not isinstance(entries, dict):
        raise ValueError("invalid entries")
    for key, value in entries.items():
        part = PurePosixPath(key)
        if not key or key == "." or part.is_absolute() or ".." in part.parts or part.as_posix() != key or "\0" in key:
            raise ValueError("invalid manifest path")
        if not isinstance(value, dict):
            raise ValueError("invalid entry")
        kind = value.get("kind")
        mode = value.get("mode")
        valid_mode = type(mode) is int and 0 <= mode <= 0o7777
        if kind == "file" and valid_mode and set(value) == {"kind", "mode", "sha256"}:
            h = value["sha256"]
            if isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h):
                continue
        if kind == "dir" and valid_mode and set(value) == {"kind", "mode"}:
            continue
        if kind == "symlink" and set(value) == {"kind", "target"} and isinstance(value["target"], str):
            continue
        raise ValueError(f"invalid entry: {key}")
    return doc


def difference(old, new):
    result = []
    for key in sorted(old.keys() | new.keys()):
        if key not in old:
            changes = ["added"]
        elif key not in new:
            changes = ["removed"]
        elif old[key]["kind"] != new[key]["kind"]:
            changes = ["type"]
        else:
            changes = [label for field, label in (("sha256", "content"), ("mode", "permissions"), ("target", "link_target"))
                       if old[key].get(field) != new[key].get(field)]
        if changes:
            result.append({"path": key, "changes": changes})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("baseline", "check"):
        command = sub.add_parser(name)
        command.add_argument("root", type=Path)
        command.add_argument("manifest", type=Path)
        if name == "baseline":
            command.add_argument("--exclude", action="append", default=[], metavar="GLOB")
    args = parser.parse_args()
    try:
        if not hasattr(os, "O_NOFOLLOW"):
            raise ValueError("this tool needs POSIX no-follow file support")
        if args.root.is_symlink():
            raise ValueError("root cannot be a symlink")
        root = args.root.resolve(strict=True)
        if not root.is_dir():
            raise ValueError("root must be a directory")
        manifest = args.manifest
        if manifest.is_symlink() or manifest.resolve().is_relative_to(root):
            raise ValueError("manifest must be a regular file outside the watched root")
        if args.command == "baseline":
            if not all(args.exclude):
                raise ValueError("exclude patterns cannot be empty")
            entries = snapshot(root, args.exclude)
            serialized = json.dumps({"version": 1, "exclude": args.exclude, "entries": entries},
                                    indent=2, sort_keys=True) + "\n"
            with os.fdopen(os.open(manifest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
                           "w", encoding="utf-8") as stream:
                stream.write(serialized)
            print(json.dumps({"tracked": len(entries)}))
            return 0
        if not stat.S_ISREG(manifest.lstat().st_mode):
            raise ValueError("manifest must be a regular file")
        doc = load_manifest(manifest)
        changes = difference(doc["entries"], snapshot(root, doc["exclude"]))
        print(json.dumps({"changes": changes}, indent=2))
        return 1 if changes else 0
    except (OSError, ValueError) as error:
        print(f"integrity: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
