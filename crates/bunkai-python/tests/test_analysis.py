"""Run with an installed wheel from this checkout."""
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest

from bunkai import Analysis

SAMPLE = Path(__file__).resolve().parents[3] / "samples" / "hello_x64.elf"


class AnalysisTests(unittest.TestCase):
    def test_queries(self):
        db = Analysis(SAMPLE)
        self.assertEqual(db.info()["arch"], "x86_64")
        addr = db.resolve("main")["addr"]
        self.assertIn(addr, [f["addr"] for f in db.functions()])
        self.assertTrue(db.function(addr)["blocks"])
        self.assertEqual(db.xrefs(addr)["addr"], addr)
        self.assertEqual(db.callgraph(addr)["root"], addr)
        self.assertIn("imports", db.symbols())
        self.assertTrue(db.strings())
        self.assertEqual(len(bytes.fromhex(db.hex(addr, 4)["bytes"])), 4)
        with self.assertRaises(ValueError):
            db.function("invalid")
        with self.assertRaises(LookupError):
            db.function("0xffffffffffffffff")

    def test_annotations_are_local_and_persistent(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "copy.elf"
            shutil.copyfile(SAMPLE, path)
            db = Analysis(path)
            addr = db.resolve("main")["addr"]
            db.rename(addr, "entry_function")
            db.comment(addr, "Test annotation")
            other = Analysis(path)
            self.assertEqual(other.function(addr)["name"], "entry_function")
            self.assertEqual(other.function(addr)["comment"], "Test annotation")
            self.assertEqual(Analysis(SAMPLE).function(addr)["name"], "main")


if __name__ == "__main__":
    unittest.main()
