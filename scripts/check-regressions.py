#!/usr/bin/env python3
"""tests/regressions.tsv must name only checks that run. Each non-comment
line has three tab-separated columns: check name, issue or pull request (#N),
and one line saying what broke.

A check name is `<src|tests>/.../<file>.rs::<test_fn>`: a function in that
file marked `#[test]` and not `#[ignore]`.

Reads the repository files only; prints each problem and exits 1 if any.

    python3 scripts/check-regressions.py
"""
import pathlib
import re
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
TABLE = REPO / "tests" / "regressions.tsv"
NAME = re.compile(r"^((?:src|tests)/[A-Za-z0-9_/.-]+\.rs)::([A-Za-z_][A-Za-z0-9_]*)$")
REF = re.compile(r"^#[1-9][0-9]*$")
# Attributes and doc comments between `#[test]` and the function.
ATTR_OR_DOC = re.compile(r"\s*(?:#\[[^\]]*\]|///[^\n]*|//[^\n]*)")


def test_functions(path):
    """Names of the `#[test]` functions in `path` that are not `#[ignore]`d."""
    src = path.read_text(encoding="utf-8")
    found = set()
    for m in re.finditer(r"#\[test\]", src):
        i, ignored = m.end(), False
        while True:
            a = ATTR_OR_DOC.match(src, i)
            if not a:
                break
            ignored |= "#[ignore" in a.group(0)
            i = a.end()
        f = re.compile(r"\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)").match(src, i)
        if f and not ignored:
            found.add(f.group(1))
    # `#[ignore]` written before `#[test]`
    for m in re.finditer(r"#\[ignore[^\]]*\]\s*(?:(?:#\[[^\]]*\]|///[^\n]*)\s*)*fn\s+([A-Za-z_]\w*)", src):
        found.discard(m.group(1))
    return found


def main():
    problems, seen, cache = [], set(), {}
    for n, line in enumerate(TABLE.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        cols = line.split("\t")
        where = f"tests/regressions.tsv:{n}"
        if len(cols) != 3 or not all(c.strip() for c in cols):
            problems.append(f"{where}: want three tab-separated columns: check, #N, what broke")
            continue
        name, ref, _ = cols
        if not REF.match(ref):
            problems.append(f"{where}: {ref!r} is not an issue or pull request (#N)")
        if name in seen:
            problems.append(f"{where}: {name} is listed twice")
        seen.add(name)
        m = NAME.match(name)
        if not m:
            problems.append(f"{where}: {name!r} is not <src|tests>/<file>.rs::<test_fn>")
            continue
        path = REPO / m.group(1)
        if not path.is_file():
            problems.append(f"{where}: {m.group(1)} does not exist")
            continue
        if path not in cache:
            cache[path] = test_functions(path)
        if m.group(2) not in cache[path]:
            problems.append(f"{where}: {m.group(1)} has no #[test] fn {m.group(2)} that runs")
    for p in problems:
        print(p, file=sys.stderr)
    if not problems:
        print(f"{len(seen)} regression checks, each a test that runs.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
