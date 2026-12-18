import setup from "./console.py?raw";
import type * as PyodideModule from "pyodide";
import type { PyodideAPI } from "pyodide";

let runtime: PyodideAPI | undefined;

async function run(indexURL: string, code: string, snapshot: unknown) {
  if (!runtime) {
    const loader: typeof PyodideModule = await import(/* @vite-ignore */ indexURL + "pyodide.mjs");
    const py = await loader.loadPyodide({ indexURL, stdin: () => null });
    py.runPython(setup);
    runtime = py;
  }
  // Neither the script nor any strings from the binary become part of the wrapper.
  runtime.globals.set("_code", code);
  runtime.globals.set("_snapshot", JSON.stringify(snapshot));
  try {
    const result = await runtime.runPythonAsync("await execute(_code, _snapshot)");
    self.postMessage(JSON.parse(result));
  } finally {
    runtime.globals.delete("_snapshot");
    runtime.globals.delete("_code");
  }
}

self.onmessage = ({ data }: MessageEvent<{ indexURL: string; code: string; snapshot: unknown }>) => {
  run(data.indexURL, data.code, data.snapshot).catch((error: unknown) =>
    self.postMessage({ error: true, text: String(error) }),
  );
};
