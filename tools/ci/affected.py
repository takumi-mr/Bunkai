#!/usr/bin/env python3
"""Decides what CI has to run for a change (ADR-0059).

    python3 tools/ci/affected.py --base origin/main      # a pull request
    python3 tools/ci/affected.py --full                  # everything (a push to main)
    python3 tools/ci/affected.py --files a.rs b.md       # for tests and for trying it out

It prints one JSON object (see `plan`). The rules, in order of strength:

  - `--full`, or a file that is not known to be harmless: everything runs;
  - a file of a crate: the crate and every crate that depends on it, through any kind
    of dependency (the tests of a crate use its dev-dependencies too);
  - the files of the UI and of the generated API: the crates that embed or generate them,
    and the checks of the UI;
  - documents and the like: no Rust at all.

Only the standard library and `cargo metadata` are used.
"""

import argparse
import json
import subprocess
import sys
from pathlib import PurePosixPath

# Files that make everything run: they change how all the crates are built or checked.
FULL_NAMES = {
    "Cargo.lock",
    "Cargo.toml",
    "Taskfile.yml",
    "rustfmt.toml",
    "rust-toolchain",
    "rust-toolchain.toml",
    "release-please-config.json",
}
FULL_DIRS = (".github/", "samples/", "docker/", "tools/llvm/", "wit/", ".cargo/")
# Files that no Rust code reads.
HARMLESS_DIRS = ("docs/",)
HARMLESS_NAMES = {
    "CHANGELOG.md",
    "README.md",
    "TODO.md",
    "AGENTS.md",
    "CLAUDE.md",
    ".gitignore",
    ".gitattributes",
}
# Dependency files: the licenses of the dependencies are checked against them.
LICENSE_FILES = {"Cargo.lock", "Cargo.toml", "about.toml", "about.hbs", "THIRD_PARTY_LICENSES.md"}

# The crates whose change can change what the decompiler produces, which is what the
# differential tests (`equiv`) compare, and the crates that the LLVM steps build.
DECOMPILER = {"bunkai-core", "bunkai-llvm", "bunkai-decomp", "bunkai-lang", "bunkai-service"}
LLVM = {"bunkai-llvm"}
# The test target that needs gcc, clang and opt, in the package `bunkai`.
EQUIV = ("bunkai", "equiv")
LIB_KINDS = {"lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"}

UI_CRATES = {"bunkai", "bunkai-app"}


def workspace(metadata):
    """(directory of each crate -> name, crate -> crates it depends on, crate -> cargo targets)."""
    packages = metadata["packages"]
    names = {p["name"] for p in packages}
    root = metadata["workspace_root"].replace("\\", "/").rstrip("/") + "/"
    dirs, deps, targets = {}, {}, {}
    for p in packages:
        manifest = p["manifest_path"].replace("\\", "/")
        dirs[str(PurePosixPath(manifest).parent.relative_to(PurePosixPath(root)))] = p["name"]
        # all kinds: normal, dev and build dependencies
        deps[p["name"]] = {d["name"] for d in p["dependencies"] if d["name"] in names}
        targets[p["name"]] = p["targets"]
    return dirs, deps, targets


def test_flags_without(targets, excluded_test):
    """Cargo target flags that run everything in a package except one integration test."""
    flags = []
    if any(LIB_KINDS & set(t["kind"]) for t in targets):
        flags.append("--lib")
    if any("bin" in t["kind"] for t in targets):
        flags.append("--bins")
    tests = sorted(t["name"] for t in targets if "test" in t["kind"] and t["name"] != excluded_test)
    flags.extend(f"--test {t}" for t in tests)
    return flags


def dependents(seeds, deps):
    """The seeds and every crate that depends on one of them, directly or not."""
    out = set(seeds)
    grew = True
    while grew:
        grew = False
        for name, on in deps.items():
            if name not in out and on & out:
                out.add(name)
                grew = True
    return out


def classify(path, dirs):
    """('crate', name) | ('full', None) | ('ui', None) | ('api', None) | ('harmless', None)."""
    path = path.replace("\\", "/")
    name = PurePosixPath(path).name
    # the longest crate directory that contains the file
    best = max((d for d in dirs if path.startswith(d + "/")), key=len, default=None)
    if best is not None:
        return ("crate", dirs[best])
    if name in FULL_NAMES and "/" not in path or path.startswith(FULL_DIRS):
        return ("full", None)
    if path == "app/openapi.json" or path.startswith("tools/openapi/"):
        return ("api", None)
    if path.startswith("app/"):
        return ("ui", None)
    if path.startswith(HARMLESS_DIRS) or ("/" not in path and name in HARMLESS_NAMES):
        return ("harmless", None)
    if path.startswith(("tools/adr/", "tools/ci/", "tools/licenses/")) or path in LICENSE_FILES:
        return ("harmless", None)
    # unknown: be safe
    return ("full", None)


def plan(files, metadata, full=False):
    dirs, deps, targets = workspace(metadata)
    everything = set(deps)
    seeds, ui, reasons = set(), False, []
    for f in files:
        kind, crate = classify(f, dirs)
        if kind == "full":
            full = True
            reasons.append(f)
        elif kind == "crate":
            seeds.add(crate)
        elif kind == "api":
            seeds.add("bunkai-api")
            ui = True
        elif kind == "ui":
            seeds |= UI_CRATES
            ui = True
    affected = everything if full else dependents(seeds, deps)
    run_licenses = full or any(
        f.replace("\\", "/") in LICENSE_FILES or f.replace("\\", "/").startswith("tools/licenses/")
        for f in files
    )
    # The harness lives in the CLI crate, outside the decompiler's dependencies.
    equiv = full or bool(affected & DECOMPILER) or any(
        path == "crates/bunkai/tests/equiv.rs" or path.startswith("crates/bunkai/tests/equiv/")
        for path in (f.replace("\\", "/") for f in files)
    )
    llvm = full or bool(affected & LLVM)

    test_args, clippy_args = [], []
    if full:
        test_args, clippy_args = ["--workspace"], ["--workspace"]
    elif affected:
        others = sorted(affected - {EQUIV[0]})
        if others:
            test_args.append(" ".join(f"-p {n}" for n in others))
        if EQUIV[0] in affected:
            if equiv:
                test_args.append(f"-p {EQUIV[0]}")
            else:
                flags = test_flags_without(targets[EQUIV[0]], EQUIV[1])
                if flags:
                    test_args.append(f"-p {EQUIV[0]} {' '.join(flags)}")
        clippy_args = [" ".join(f"-p {n}" for n in sorted(affected))]
    return {
        "full": full,
        "full_because": reasons,
        "crates": sorted(affected),
        "rust": bool(affected),
        "ui": full or ui,
        "licenses": run_licenses,
        "equiv": equiv,
        "llvm": llvm,
        "test_args": test_args,
        "clippy_args": clippy_args,
    }


def changed_files(base):
    merge_base = subprocess.run(
        ["git", "merge-base", base, "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    out = subprocess.run(
        ["git", "diff", "--name-only", merge_base, "HEAD"], capture_output=True, text=True, check=True
    ).stdout
    return [l for l in out.splitlines() if l]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", help="git ref the change is made against (default origin/main)")
    ap.add_argument("--full", action="store_true", help="run everything")
    ap.add_argument("--files", nargs="*", help="the changed files, instead of git diff")
    ap.add_argument("--github-output", help="also append the plan to this file, as GitHub step outputs")
    args = ap.parse_args(argv)
    metadata = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--no-deps"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )
    files = args.files if args.files is not None else ([] if args.full else changed_files(args.base or "origin/main"))
    result = plan(files, metadata, full=args.full)
    print(json.dumps(result, indent=2))
    if args.github_output:
        with open(args.github_output, "a", encoding="utf-8") as out:
            for key, value in result.items():
                out.write(f"{key}={json.dumps(value) if isinstance(value, (list, bool)) else value}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
