// One API, two transports: Tauri IPC in the desktop app, HTTP in browser mode.
import type { Decompiled, Suggestions, CallGraph, Func, FuncSummary, HexDump, Info, RawOptions, Resolved, StringEntry, Symbols, Xrefs } from "./types";

export const isTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

async function call<T>(cmd: string, args: Record<string, unknown> = {}, http?: { path: string; method?: string; body?: unknown }): Promise<T> {
  if (isTauri) {
    const { invoke } = await import("@tauri-apps/api/core");
    try {
      return await invoke<T>(cmd, args);
    } catch (e: unknown) {
      throw new Error(typeof e === "object" && e && "message" in e ? String((e as { message: string }).message) : String(e));
    }
  }
  const h = http ?? { path: "/" + cmd };
  const r = await fetch("/api" + h.path, {
    method: h.method ?? "GET",
    headers: h.body !== undefined && !(h.body instanceof ArrayBuffer) ? { "content-type": "application/json" } : undefined,
    body: h.body === undefined ? undefined : h.body instanceof ArrayBuffer ? h.body : JSON.stringify(h.body),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j as T;
}

const q = encodeURIComponent;

export const api = {
  info: () => call<Info>("info"),
  functions: () => call<FuncSummary[]>("functions"),
  func: (addr: string) => call<Func>("function", { addr }, { path: `/function/${addr}` }),
  decompile: (addr: string) => call<Decompiled>("decompile", { addr }, { path: `/decompile/${addr}` }),
  symbols: () => call<Symbols>("symbols"),
  strings: () => call<StringEntry[]>("strings"),
  xrefs: (addr: string) => call<Xrefs>("xrefs", { addr }, { path: `/xrefs/${addr}` }),
  callgraph: (addr: string) => call<CallGraph>("callgraph", { addr }, { path: `/callgraph/${addr}` }),
  hex: (addr: string, len = 2048) => call<HexDump>("hex", { addr, len }, { path: `/hex?addr=${q(addr)}&len=${len}` }),
  resolve: (s: string) => call<Resolved>("resolve", { q: s }, { path: `/resolve?q=${q(s)}` }),
  rename: (addr: string, name: string) => call("rename", { addr, name }, { path: "/rename", method: "POST", body: { addr, name } }),
  /** how decompiled integer types are spelled: auto, fixed, lp64, llp64, ilp32, ip16l32 */
  /** source language profile: auto, or an id from `Decompiled.langs` */
  setLang: (name: string) => call("set_lang", { name }, { path: "/lang", method: "POST", body: { name } }),
  setDataModel: (name: string) => call("set_data_model", { name }, { path: "/data_model", method: "POST", body: { name } }),
  renameVar: (addr: string, slot: string, name: string) => call("rename_var", { addr, slot, name }, { path: "/rename_var", method: "POST", body: { addr, slot, name } }),
  suggestions: () => call<Suggestions>("suggestions"),
  /** accept (becomes a user name / comment) or reject a provisional AI name; `slot` for a variable */
  resolveSuggestion: (addr: string, accept: boolean, slot?: string) =>
    call("resolve_suggestion", { addr, slot: slot ?? null, accept }, { path: "/suggestion", method: "POST", body: { addr, slot: slot ?? null, accept } }),
  comment: (addr: string, comment: string) => call("comment", { addr, comment }, { path: "/comment", method: "POST", body: { addr, comment } }),

  /** desktop: analyse a file on disk */
  openPath: (path: string, raw?: RawOptions) => call<{ functions: number }>("open_path", { path, raw }),
  /** both: analyse an in-memory file (browser upload / dropped blob) */
  openFile: async (file: File, raw: RawOptions = {}) => {
    const buf = await file.arrayBuffer();
    if (isTauri) return call<{ functions: number }>("open_bytes", { name: file.name, data: Array.from(new Uint8Array(buf)), raw });
    const p = `/upload?name=${q(file.name)}&arch=${q(raw.arch ?? "")}&base=${q(raw.base ?? "0")}&big_endian=${raw.big_endian ? "true" : "false"}`;
    return call<{ functions: number }>("upload", {}, { path: p, method: "POST", body: buf });
  },
  startupFile: () => (isTauri ? call<string | null>("startup_file") : Promise.resolve(null)),
  projectSave: (path: string) => call("project_save", { path }),
  projectLoad: (path: string) => call("project_load", { path }),
};
