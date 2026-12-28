"""Tests of affected.py: python3 -m unittest discover tools/ci"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import affected  # noqa: E402


def package(name, deps=(), tests=(), kinds=("lib",)):
    targets = [{"name": name, "kind": [k]} for k in kinds]
    targets.extend({"name": t, "kind": ["test"]} for t in tests)
    return {
        "name": name,
        "manifest_path": f"/w/crates/{name}/Cargo.toml",
        "dependencies": [{"name": d} for d in deps],
        "targets": targets,
    }


METADATA = {
    "workspace_root": "/w",
    "packages": [
        package("core"),
        package("llvm", ["core"]),
        package("decomp", ["core", "llvm"]),
        package("emu", [], ["x64"]),  # a dev-dependency on core counts as a dependency
        package("mcp", ["core", "emu"], ["agents"]),
        package("bunkai-core"),
        package("bunkai-llvm", ["bunkai-core"]),
        package("bunkai-decomp", ["bunkai-core", "bunkai-llvm"]),
        package("bunkai-service", ["bunkai-decomp", "bunkai-llvm", "bunkai-core"]),
        package("bunkai-emu", ["bunkai-core"], ["x64"]),
        package("bunkai-mcp", ["bunkai-emu", "bunkai-core", "bunkai-service"], ["agents"]),
        package("bunkai-api", ["bunkai-service"]),
        package("bunkai", ["bunkai-mcp", "bunkai-api", "bunkai-decomp"], ["equiv", "wasm_plugins"], kinds=("bin",)),
    ],
}
METADATA["packages"].append(
    {
        "name": "bunkai-app",
        "manifest_path": "/w/app/src-tauri/Cargo.toml",
        "dependencies": [{"name": "bunkai-api"}],
        "targets": [],
    }
)


def run(*files, full=False):
    return affected.plan(list(files), METADATA, full=full)


class Affected(unittest.TestCase):
    def test_dependents_are_included_through_any_depth(self):
        p = run("crates/bunkai-llvm/src/lib.rs")
        self.assertEqual(
            set(p["crates"]),
            {"bunkai-llvm", "bunkai-decomp", "bunkai-service", "bunkai-mcp", "bunkai-api", "bunkai", "bunkai-app"},
        )
        self.assertTrue(p["equiv"] and p["llvm"])

    def test_an_emulator_change_skips_the_decompiler_steps(self):
        p = run("crates/bunkai-emu/src/x64.rs")
        self.assertEqual(set(p["crates"]), {"bunkai-emu", "bunkai-mcp", "bunkai"})
        self.assertFalse(p["equiv"] or p["llvm"] or p["full"])
        # `bunkai` is tested (it has a binary target and no library target), but not its differential test
        self.assertIn("-p bunkai --bins --test wasm_plugins", p["test_args"])
        self.assertNotIn("equiv", " ".join(p["test_args"]))

    def test_target_flags_include_lib_only_when_the_package_has_one(self):
        bin_only = [{"name": "bunkai", "kind": ["bin"]}, {"name": "equiv", "kind": ["test"]}]
        self.assertEqual(affected.test_flags_without(bin_only, "equiv"), ["--bins"])
        lib_and_bin = [{"name": "bunkai", "kind": ["rlib"]}, *bin_only, {"name": "wasm_plugins", "kind": ["test"]}]
        self.assertEqual(
            affected.test_flags_without(lib_and_bin, "equiv"),
            ["--lib", "--bins", "--test wasm_plugins"],
        )

    def test_real_workspace_target_flags_match_existing_targets(self):
        root = Path(__file__).resolve().parents[2]
        real_meta = json.loads(
            subprocess.run(
                ["cargo", "metadata", "--format-version", "1", "--no-deps"],
                cwd=root,
                capture_output=True,
                text=True,
                check=True,
            ).stdout
        )
        p = affected.plan(["crates/bunkai/src/main.rs"], real_meta)
        self.assertFalse(p["equiv"])
        self.assertEqual(len(p["test_args"]), 1)
        arg = p["test_args"][0]
        bunkai_targets = next(pkg["targets"] for pkg in real_meta["packages"] if pkg["name"] == "bunkai")
        self.assertEqual("--lib" in arg.split(), any(affected.LIB_KINDS & set(t["kind"]) for t in bunkai_targets))
        self.assertEqual("--bins" in arg.split(), any("bin" in t["kind"] for t in bunkai_targets))
        self.assertNotIn("equiv", arg)
        self.assertIn("--test wasm_plugins", arg)

    def test_a_decompiler_change_tests_the_whole_bunkai_package(self):
        p = run("crates/bunkai-decomp/src/lib.rs")
        self.assertIn("-p bunkai", p["test_args"])

    def test_equivalence_harness_and_fixtures_run_native_and_cross_checks(self):
        for path in ("crates/bunkai/tests/equiv.rs", "crates/bunkai/tests/equiv/driver.c",
                     r"crates\bunkai\tests\equiv\funcs.c"):
            p = run(path)
            self.assertTrue(p["equiv"], path)
            self.assertEqual(p["test_args"], ["-p bunkai"])
            self.assertFalse(p["full"] or p["llvm"])
        self.assertFalse(run("crates/bunkai/tests/wasm_plugins.rs")["equiv"])

    def test_documents_run_no_rust(self):
        p = run("docs/adr/0001-x.md", "README.md", "TODO.md", "tools/adr/check.py")
        self.assertFalse(p["rust"] or p["full"] or p["licenses"])
        self.assertEqual(p["test_args"], [])

    def test_what_changes_every_build_runs_everything(self):
        for f in ["Cargo.lock", "Taskfile.yml", ".github/workflows/ci.yml", "samples/hello.c", "docker/dev.Dockerfile"]:
            p = run(f)
            self.assertTrue(p["full"] and p["equiv"] and p["llvm"] and p["licenses"], f)
            self.assertEqual(p["test_args"], ["--workspace"])

    def test_an_unknown_file_is_not_trusted(self):
        self.assertTrue(run("something/new.txt")["full"])

    def test_the_ui_runs_its_checks_and_the_crates_that_embed_it(self):
        p = run("app/src/components/Listing.tsx")
        self.assertTrue(p["ui"])
        self.assertEqual(set(p["crates"]), {"bunkai", "bunkai-app"})
        self.assertFalse(p["equiv"])

    def test_the_api_description_is_checked_with_the_ui(self):
        p = run("app/openapi.json")
        self.assertTrue(p["ui"])
        self.assertIn("bunkai-api", p["crates"])

    def test_licenses_only_when_dependencies_may_change(self):
        self.assertTrue(run("about.toml")["licenses"])
        self.assertTrue(run("crates/bunkai-emu/Cargo.toml")["crates"])
        self.assertFalse(run("crates/bunkai-emu/src/x64.rs")["licenses"])

    def test_a_push_to_main_runs_everything(self):
        p = run(full=True)
        self.assertTrue(p["full"] and p["equiv"] and p["llvm"] and p["licenses"] and p["ui"])


if __name__ == "__main__":
    unittest.main()
