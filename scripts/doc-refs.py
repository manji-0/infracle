#!/usr/bin/env python3
"""Checks the `file.rs:LINE` `name` references of a Markdown document against the source.

A reference is a code span `file.rs:LINE` followed by a code span `name`. It holds when line
LINE of the file defines `name` (`fn name`, `struct name`, `enum name`, `impl ... name` or
`const name`). With --fix, a reference that no longer holds is moved to the line that defines
`name` now, when exactly one line does. References with no name after them are listed as
unchecked. The file is looked up by its path relative to crates/infracle-core/src, or by its
base name anywhere under crates/.

usage: scripts/doc-refs.py [--fix] DOC.md...
Exit code: 0 when every named reference holds (after fixing), 1 otherwise.
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REF = re.compile(r"`([\w/]+\.rs):(\d+)`(\s*`([\w:]+)`)?")


def source(name):
    direct = ROOT / "crates/infracle-core/src" / name
    if direct.exists():
        return direct
    hits = [p for p in (ROOT / "crates").rglob(pathlib.Path(name).name) if "target" not in p.parts]
    return hits[0] if len(hits) == 1 else None


def defines(line, name):
    ident = name.split("::")[-1]
    return re.search(rf"\b(fn|struct|enum|const|static|type|trait|mod)\s+{re.escape(ident)}\b", line) or (
        line.lstrip().startswith("impl") and re.search(rf"\b{re.escape(ident)}\b", line))


def main(args):
    fix = "--fix" in args
    docs = [a for a in args if a != "--fix"]
    bad = 0
    for doc in docs:
        path = pathlib.Path(doc)
        text = path.read_text()

        def check(m):
            nonlocal bad
            file, line, name = m.group(1), int(m.group(2)), m.group(4)
            src = source(file)
            if src is None:
                print(f"{doc}: `{file}:{line}`: no such source file")
                bad += 1
                return m.group(0)
            lines = src.read_text().splitlines()
            if name is None:
                print(f"{doc}: `{file}:{line}`: unchecked (no name after it)")
                return m.group(0)
            if 0 < line <= len(lines) and defines(lines[line - 1], name):
                return m.group(0)
            found = [i + 1 for i, l in enumerate(lines) if defines(l, name)]
            if fix and len(found) == 1:
                print(f"{doc}: `{file}:{line}` `{name}` -> {found[0]}")
                return m.group(0).replace(f"{file}:{line}", f"{file}:{found[0]}", 1)
            print(f"{doc}: `{file}:{line}` `{name}`: does not hold (defined at {found or 'nowhere'})")
            bad += 1
            return m.group(0)

        new = REF.sub(check, text)
        if fix and new != text:
            path.write_text(new)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
