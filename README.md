# File Integrity Monitor

Record a baseline of local configuration files, then see what changed. The
report separates new and missing paths, content changes, POSIX permission
changes, object type changes, and symbolic links with changed targets. File
contents are never stored or printed. Requires Python 3.10+ on Linux/macOS;
no network access or packages needed.

## Try it on invented files

```sh
mkdir -p demo/runtime
printf 'mode=normal\n' > demo/service.conf
printf 'synthetic note\n' > demo/retire.txt
python3 integrity.py baseline demo demo-baseline.json --exclude runtime
python3 integrity.py check demo demo-baseline.json
printf 'mode=maintenance\n' > demo/service.conf
rm demo/retire.txt
printf 'new synthetic note\n' > demo/new.txt
python3 integrity.py check demo demo-baseline.json
```

The last check reports an addition, a removal, and a content change. The
exclude is saved in the baseline: matching directory paths and their children
are skipped. Patterns use case-sensitive shell-style matching on the full
relative path; `*` may match across separators. The baseline must be outside
the watched root and is never overwritten. Exit status: 0 for a new baseline
or no changes, 1 for differences, 2 for invalid input or scan failure.

**Exercise:** Set a different permission mode on `new.txt` after creating a
new baseline under a different manifest name. Check for a permissions-only
change. Create a symlink to a separate synthetic file outside the watched
root, baseline it, then change that outside file. The check should stay clean
because the scanner records the link text and does not follow the link.

Use a trusted, quiescent root and keep the manifest outside the watched tree in
a directory that only trusted users can edit. The manifest includes local paths
and link targets; review before sharing. This compares snapshots rather than
watching real-time events. It does not track file owners, ACLs, timestamps,
extended attributes or changes made and undone between checks. This is not an
atomic snapshot or a security boundary against concurrent adversarial changes.
Do not run on a hostile or actively mutating tree.

```sh
python3 -m unittest -v
```
