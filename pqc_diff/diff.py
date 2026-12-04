"""Read a unified diff and return findings on added lines only."""
from __future__ import annotations
import os, re, subprocess
from dataclasses import dataclass
from typing import Iterable, List
from .rules import COMPILED, EXEMPT, SKIP_EXT


@dataclass
class Finding:
    file: str
    line: int
    rule: str
    algorithm: str
    text: str


HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def scan_diff(lines: Iterable[str], include_docs: bool = False) -> List[Finding]:
    out, f, ln = [], None, 0
    for raw in lines:
        line = raw.rstrip("\n")
        if line.startswith("+++ "):
            p = line[4:].strip()
            f = None if p == "/dev/null" else (p[2:] if p.startswith("b/") else p)
            continue
        if line.startswith("diff --git") or line.startswith("--- "):
            continue
        m = HUNK.match(line)
        if m:
            ln = int(m.group(1)); continue
        if f is None:
            continue
        if line.startswith("+"):
            body = line[1:]
            if (include_docs or os.path.splitext(f)[1].lower() not in SKIP_EXT) and not EXEMPT.search(body):
                for rid, alg, rx in COMPILED:
                    if rx.search(body):
                        out.append(Finding(f, ln, rid, alg, body.strip()[:160])); break
            ln += 1
        elif line.startswith(" "):
            ln += 1
    return out


def git_diff(base: str, staged: bool = False) -> List[str]:
    cmd = ["git", "diff", "--no-color", "-U0"] + (["--cached"] if staged else [f"{base}...HEAD"])
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.splitlines()
