#!/usr/bin/env python3
"""Checks of the Architecture Decision Records in docs/adr (see docs/adr/README.md).

Guard (always):
  - every record is docs/adr/NNNN-kebab-case-title.md, and its title is `# ADR-NNNN: ...`
    with the number of the file name
  - no two records share a number
  - every record has a valid `- Status:` line (Proposed / Accepted / Deprecated /
    Superseded by ADR-NNNN, where ADR-NNNN exists)
  - the index (docs/adr/README.md) lists every record, with the status of the record,
    and lists nothing else

Immutability (with --base <git ref>): a record that is Accepted at the base
  - is neither deleted nor renamed
  - changes only in its Status line, to Deprecated or Superseded by ADR-NNNN
    (with --allow-amend, other edits are reported as warnings instead: typo and link fixes)

Only the standard library is used, so it runs wherever Python 3.9+ does.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ADR_DIR = "docs/adr"
INDEX = "README.md"
NOT_RECORDS = {INDEX, "template.md"}

FILE_RE = re.compile(r"^(\d{4})-[a-z0-9]+(?:-[a-z0-9]+)*\.md$")
TITLE_RE = re.compile(r"^# ADR-(\d{4}): \S")
STATUS_RE = re.compile(r"^- Status: (.+?)\s*$", re.M)
VALID_STATUS = re.compile(r"^(Proposed|Accepted|Deprecated|Superseded by ADR-(\d{4}))$")
ROW_RE = re.compile(r"^\|\s*\[(\d{4})\]\(([^)]+)\)\s*\|(.*)\|\s*([^|]+?)\s*\|\s*$")


def status_of(text):
    m = STATUS_RE.search(text)
    return m.group(1) if m else None


def records(dir_path):
    """The record files in the directory: {file name: text}."""
    out = {}
    for p in sorted(dir_path.glob("*.md")):
        if p.name not in NOT_RECORDS:
            out[p.name] = p.read_text(encoding="utf-8")
    return out


def guard(errors):
    adr = ROOT / ADR_DIR
    recs = records(adr)
    numbers = {}
    statuses = {}
    for name, text in recs.items():
        m = FILE_RE.match(name)
        if not m:
            errors.append(f"{name}: the name is not NNNN-kebab-case-title.md")
            continue
        num = m.group(1)
        numbers.setdefault(num, []).append(name)
        first = text.lstrip("﻿").splitlines()[0] if text.strip() else ""
        t = TITLE_RE.match(first)
        if not t:
            errors.append(f"{name}: the first line is not `# ADR-{num}: <title>`")
        elif t.group(1) != num:
            errors.append(f"{name}: the title says ADR-{t.group(1)}, the file name {num}")
        st = status_of(text)
        if st is None:
            errors.append(f"{name}: no `- Status: ...` line")
        elif not VALID_STATUS.match(st):
            errors.append(f"{name}: unknown status `{st}`")
        statuses[name] = st
    for num, names in numbers.items():
        if len(names) > 1:
            errors.append(f"ADR-{num} is used by {', '.join(names)}")
    for name, st in statuses.items():
        m = VALID_STATUS.match(st or "")
        if m and m.group(2) and m.group(2) not in numbers:
            errors.append(f"{name}: superseded by ADR-{m.group(2)}, which does not exist")

    index = adr / INDEX
    if not index.exists():
        errors.append(f"{ADR_DIR}/{INDEX} is missing")
        return
    listed = {}
    for line in index.read_text(encoding="utf-8").splitlines():
        r = ROW_RE.match(line)
        if r:
            num, link, _, st = r.groups()
            if link in listed:
                errors.append(f"{INDEX}: {link} is listed twice")
            listed[link] = (num, st)
    for name, st in statuses.items():
        if name not in listed:
            errors.append(f"{INDEX}: {name} is not listed")
            continue
        num, listed_st = listed[name]
        if not name.startswith(num):
            errors.append(f"{INDEX}: {name} is listed as {num}")
        if st and listed_st != st:
            errors.append(f"{INDEX}: {name} is listed as `{listed_st}`, the record says `{st}`")
    for link in listed:
        if link not in recs:
            errors.append(f"{INDEX}: lists {link}, which does not exist")


def git(*args):
    return subprocess.run(
        ["git", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8"
    )


def without_status(text):
    return STATUS_RE.sub("- Status: <status>", text.replace("\r\n", "\n"), count=1)


def immutability(base, allow_amend, errors, warnings):
    if git("rev-parse", "--verify", "-q", f"{base}^{{commit}}").returncode != 0:
        warnings.append(f"base `{base}` not found: the immutability check was skipped")
        return
    ls = git("ls-tree", "--name-only", f"{base}:{ADR_DIR}")
    if ls.returncode != 0:
        return  # no records at the base
    for name in ls.stdout.split():
        if name in NOT_RECORDS or not name.endswith(".md"):
            continue
        old = git("show", f"{base}:{ADR_DIR}/{name}").stdout
        if status_of(old) != "Accepted":
            continue
        path = ROOT / ADR_DIR / name
        if not path.exists():
            errors.append(f"{name}: an Accepted record was deleted or renamed")
            continue
        new = path.read_text(encoding="utf-8")
        if new.replace("\r\n", "\n") == old.replace("\r\n", "\n"):
            continue
        st = status_of(new)
        if st != "Accepted" and not (st == "Deprecated" or (st or "").startswith("Superseded by ADR-")):
            errors.append(f"{name}: an Accepted record can only become Deprecated or Superseded, not `{st}`")
        if without_status(new) != without_status(old):
            msg = f"{name}: the body of an Accepted record was edited"
            if allow_amend:
                warnings.append(msg + " (allowed by adr-amend)")
            else:
                errors.append(msg + "; write a new record that supersedes it (typo and link fixes: label the PR adr-amend)")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--base", help="git ref to check the immutability of Accepted records against")
    ap.add_argument("--allow-amend", action="store_true", help="edits of Accepted bodies are warnings (adr-amend label)")
    args = ap.parse_args()

    errors, warnings = [], []
    guard(errors)
    if args.base:
        immutability(args.base, args.allow_amend, errors, warnings)
    for w in warnings:
        print(f"warning: {w}")
    for e in errors:
        print(f"error: {e}")
    if errors:
        return 1
    print(f"ADR check passed ({len(records(ROOT / ADR_DIR))} records)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
