from __future__ import annotations
import argparse, json, sys
from . import __version__
from .diff import git_diff, scan_diff


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="pqc-diff", description="Fail when a change ADDS quantum-vulnerable public key crypto.")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--base", default="origin/main", help="compare HEAD against this ref (default origin/main)")
    src.add_argument("--staged", action="store_true", help="check staged changes (pre-commit)")
    src.add_argument("--diff-file", help="read a unified diff from a file, or - for stdin")
    ap.add_argument("--include-docs", action="store_true", help="also check .md/.txt files")
    ap.add_argument("--format", choices=["text", "json", "github"], default="text")
    ap.add_argument("--warn-only", action="store_true", help="report but exit 0")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)
    if a.diff_file:
        lines = sys.stdin.read().splitlines() if a.diff_file == "-" else open(a.diff_file).read().splitlines()
    else:
        lines = git_diff(a.base, a.staged)
    found = scan_diff(lines, a.include_docs)
    if a.format == "json":
        print(json.dumps([f.__dict__ for f in found], indent=2))
    elif a.format == "github":
        for f in found:
            print(f"::error file={f.file},line={f.line},title={f.rule} {f.algorithm}::Adds quantum-vulnerable {f.algorithm}. Use ML-KEM / ML-DSA (or a hybrid), or mark the line 'pqc-ok' with a reason.")
    else:
        for f in found:
            print(f"{f.file}:{f.line}: {f.rule} {f.algorithm}: {f.text}")
        print(f"{len(found)} new quantum-vulnerable usage(s)" if found else "No new quantum-vulnerable crypto in this change.")
    return 1 if found and not a.warn_only else 0


if __name__ == "__main__":
    sys.exit(main())
