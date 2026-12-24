// One typed client for the API in openapi.json. Browser mode reaches it over
// HTTP; the desktop app over its `bunkai:` URL scheme, answered in process.
import { convertFileSrc } from "@tauri-apps/api/core";
import createClient from "openapi-fetch";
import type { paths } from "./schema";
import type { CallGraph, RawOptions, Settings, StructChange } from "./types";

export const isTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

// `bunkai://localhost` or `http://bunkai.localhost`, depending on the platform
const baseUrl = isTauri ? convertFileSrc("", "bunkai").replace(/\/$/, "") : "";
const client = createClient<paths>({ baseUrl });

/** the response body, or the server's error message as an exception */
async function body<T>(request: Promise<{ data?: T; error?: unknown; response: Response }>): Promise<T> {
  const { data, error, response } = await request;
  if (response.ok) return data as T;
  const message = typeof error === "object" && error && "error" in error ? String(error.error) : "";
  throw new Error(message || response.statusText || `HTTP ${response.status}`);
}

const at = (addr: string) => ({ params: { path: { addr } } });

export const api = {
  /** what is open: a program, a source tree, or nothing */
  target: () => body(client.GET("/api/target")),
  sources: () => body(client.GET("/api/sources")),
  sourceText: (path: string) => body(client.GET("/api/sources/text", { params: { query: { path } } })),
  info: () => body(client.GET("/api/info")),
  functions: () => body(client.GET("/api/functions")),
  func: (addr: string) => body(client.GET("/api/function/{addr}", at(addr))),
  decompile: (addr: string) => body(client.GET("/api/decompile/{addr}", at(addr))),
  /** scan every function; the confidence filter is applied by the panel */
  vulns: () => body(client.GET("/api/vulns")),
  protections: () => body(client.GET("/api/protections")),
  /** the protections of every native library of the open APK */
  packageProtections: () => body(client.GET("/api/package/protections")),
  symbols: () => body(client.GET("/api/symbols")),
  strings: () => body(client.GET("/api/strings")),
  xrefs: (addr: string) => body(client.GET("/api/xrefs/{addr}", at(addr))),
  // openapi-fetch widens tuples to arrays, so the schema type is restated
  callgraph: (addr: string) => body(client.GET("/api/callgraph/{addr}", at(addr))) as Promise<CallGraph>,
  /** the memory image of the program, for the emulator */
  image: () => body(client.GET("/api/image")),
  hex: (addr: string, len = 2048) => body(client.GET("/api/hex", { params: { query: { addr, len } } })),
  resolve: (q: string) => body(client.GET("/api/resolve", { params: { query: { q } } })),
  rename: (addr: string, name: string) => body(client.POST("/api/rename", { body: { addr, name } })),
  setLang: (name: string) => body(client.POST("/api/lang", { body: { name } })),
  setDataModel: (name: string) => body(client.POST("/api/data_model", { body: { name } })),
  renameVar: (addr: string, slot: string, name: string) =>
    body(client.POST("/api/rename_var", { body: { addr, slot, name } })),
  editStruct: (addr: string, change: StructChange) => body(client.POST("/api/struct", { body: { addr, ...change } })),
  suggestions: () => body(client.GET("/api/suggestions")),
  /** accept (becomes a user name / comment) or reject a provisional AI name; `slot` for a variable */
  resolveSuggestion: (addr: string, accept: boolean, slot?: string) =>
    body(client.POST("/api/suggestion", { body: { addr, slot: slot ?? null, accept } })),
  comment: (addr: string, comment: string) => body(client.POST("/api/comment", { body: { addr, comment } })),

  /** analyse an in-memory file (picked or dropped) */
  openFile: async (file: File, raw: RawOptions = {}) =>
    body(
      client.POST("/api/upload", {
        params: {
          query: {
            name: file.name,
            arch: raw.arch ?? undefined,
            base: raw.base ?? undefined,
            big_endian: raw.big_endian,
          },
        },
        // sent as is; the generated type of a binary body is a number array
        body: (await file.arrayBuffer()) as unknown as number[],
        bodySerializer: b => b as unknown as ArrayBuffer,
        headers: { "content-type": "application/octet-stream" },
      }),
    ),
  /** the annotations of the open file (browser mode downloads them from `exportUrl`) */
  exportUrl: "/api/project",
  importAnnotations: (annotations: Record<string, never>) => body(client.POST("/api/project", { body: annotations })),

  // desktop only: these read and write files by path
  defineFunction: (addr: string) => body(client.POST("/api/function/define", { body: { addr } })),
  undefineFunction: (addr: string) => body(client.POST("/api/function/undefine", { body: { addr } })),
  pipeline: () => body(client.GET("/api/pipeline")),
  cancelPipeline: () => body(client.POST("/api/pipeline/cancel")),

  openPath: (path: string, raw?: RawOptions) => body(client.POST("/api/open_path", { body: { path, raw } })),
  startupFile: async () => (isTauri ? ((await body(client.GET("/api/startup_file"))).path ?? null) : null),
  workspace: async () => (isTauri ? (await body(client.GET("/api/workspace"))).workspace : null),
  createWorkspace: (path: string) => body(client.POST("/api/workspace/create", { body: { path } })),
  /** the open Android package (`null` when the file is not an APK) */
  package: async () => (await body(client.GET("/api/package"))).package,
  /** analyse a DEX file or native library of the package, or all of it (`null`) */
  selectPackageEntry: (entry: string | null) => body(client.POST("/api/package/select", { body: { entry } })),
  openWorkspace: (path: string) => body(client.POST("/api/workspace/open", { body: { path } })),
  /** copy a file into the open workspace; a binary is analysed */
  addToWorkspace: (path: string, raw?: RawOptions) => body(client.POST("/api/workspace/add", { body: { path, raw } })),
  /** open another file of the open workspace */
  selectWorkspaceFile: (id: string) => body(client.POST("/api/workspace/select", { body: { id } })),
  /** remove a file from the open workspace; the files that describe it go too */
  removeFromWorkspace: (id: string) => body(client.POST("/api/workspace/remove", { body: { id } })),
  /** put a new version of a workspace file in its place (the id and the annotations stay) */
  replaceInWorkspace: (id: string, path: string) => body(client.POST("/api/workspace/replace", { body: { id, path } })),
  /** the app's settings: the defaults outside the desktop app */
  settings: async () => (isTauri ? await body(client.GET("/api/settings")) : null),
  saveSettings: (settings: Settings) => body(client.PUT("/api/settings", { body: settings })),
  projectSave: (path: string) => body(client.POST("/api/project_save", { body: { path } })),
  projectLoad: (path: string) => body(client.POST("/api/project_load", { body: { path } })),
};
