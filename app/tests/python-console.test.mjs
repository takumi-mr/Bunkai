// Exercise the same local runtime and Python wrapper as the browser worker.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadPyodide } from "pyodide";

test("console returns values, captures errors and refreshes the snapshot", async () => {
  const py = await loadPyodide();
  py.runPython(readFileSync(new URL("../src/python/console.py", import.meta.url), "utf8"));
  async function run(code, cur = "0x1") {
    py.globals.set("_code", code);
    py.globals.set("_snapshot", JSON.stringify({ cur, funcs: [{ name: "main" }] }));
    return JSON.parse(await py.runPythonAsync("await execute(_code, _snapshot)"));
  }
  assert.equal((await run("n = len(db.functions())\nprint(db.functions()[0]['name'])")).text, "main\n");
  assert.equal((await run("n, db.here", "0x2")).text, "(1, '0x2')\n");
  const failed = await run("print('start')\n1 / 0");
  assert.ok(failed.error);
  assert.match(failed.text, /^start[\s\S]*ZeroDivisionError/);
  assert.match(failed.text, /File "<console>", line 2/);
  assert.doesNotMatch(failed.text, /_pyodide/);
  assert.ok((await run("print('a' * 70000)")).truncated);
  assert.equal((await run("n + 1")).text, "2\n");
});
