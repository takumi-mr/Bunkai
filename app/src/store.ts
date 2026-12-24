import { create } from "zustand";
import { api } from "./api";
import i18n from "./i18n";
import { findInsn } from "./insn";
import type {
  FieldRef,
  Func,
  FuncSummary,
  Info,
  PackageInfo,
  SourceText,
  SourceTree,
  StringEntry,
  Symbols,
  VulnReport,
  Workspace,
} from "./types";
import { hex } from "./util";

export type LeftTab = "files" | "functions" | "imports" | "exports" | "strings" | "sections" | "vulns" | "protections";
export type CenterTab = "listing" | "decompile" | "graph" | "callgraph" | "hex" | "python";

interface PromptState {
  title: string;
  value: string;
  hint: string;
  resolve: (v: string | null) => void;
}

/** a file of the source tree that is shown, at a line when one was asked for */
type OpenSource = SourceText & { line?: number };

interface State {
  session: number;
  info: Info | null;
  /** the open source tree; then there is no program, and `info` is `null` */
  sources: SourceTree | null;
  source: OpenSource | null;
  funcs: FuncSummary[];
  syms: Symbols | null;
  strings: StringEntry[];
  func: Func | null;
  cur: string | null;
  ltab: LeftTab;
  ctab: CenterTab;
  hist: string[];
  hpos: number;
  toast: string | null;
  busy: string | null;
  pipelineOpen: boolean;
  setPipelineOpen: (open: boolean) => void;
  prompt: PromptState | null;
  openDialog: boolean;
  /** the directory that holds the analysed files (desktop) */
  workspace: Workspace | null;
  workspaceDialog: boolean;
  settingsDialog: boolean;
  aboutDialog: boolean;
  /** the Android package that is open (an APK or one of its parts) */
  pkg: PackageInfo | null;
  pkgDialog: boolean;
  /** bumps whenever annotations change so views refetch */
  rev: number;
  /** the findings of the last scan of the open file; `null` before the first scan */
  vulns: VulnReport | null;
  vulnsBusy: boolean;
  /** the finding that is shown in detail: its index in `vulns.findings` */
  vuln: number | null;

  loadAll(): Promise<void>;
  scanVulns(): Promise<void>;
  selectVuln(i: number | null): void;
  /** show a file of the source tree */
  openSource(path: string, line?: number): Promise<void>;
  go(addr: string, push?: boolean): Promise<void>;
  back(): void;
  fwd(): void;
  select(addr: string): void;
  setLTab(t: LeftTab): void;
  setCTab(t: CenterTab): void;
  refresh(): Promise<void>;
  showToast(msg: string, ms?: number): void;
  ask(title: string, value?: string, hint?: string): Promise<string | null>;
  renameAt(): Promise<void>;
  /** say that a function starts at the current address (`true`), or that the current function is none */
  editFunction(defined: boolean): Promise<void>;
  /** name the variable kept in a stack slot of the current function */
  renameVar(slot: string, current: string): Promise<void>;
  /** name a recovered structure of the current function, or one of its fields, or retype a field */
  editStruct(struct: string, what: "name" | "type", field?: FieldRef): Promise<void>;
  addStructField(struct: string): Promise<void>;
  commentAt(): Promise<void>;
  gotoPrompt(): Promise<void>;
  setBusy(msg: string | null): void;
  setOpenDialog(v: boolean): void;
  setWorkspace(w: Workspace | null): void;
  setWorkspaceDialog(v: boolean): void;
  setSettingsDialog(v: boolean): void;
  setAboutDialog(v: boolean): void;
  setPkgDialog(v: boolean): void;
  /** analyse a DEX file or native library of the package, or all of it (`null`) */
  openPackageEntry(entry: string | null): Promise<void>;
}

let toastTimer: ReturnType<typeof setTimeout> | undefined;
/** the last request for a source file: an older answer is dropped */
let sourceRequest = 0;

export const useStore = create<State>((set, get) => ({
  session: 0,
  info: null,
  sources: null,
  source: null,
  funcs: [],
  syms: null,
  strings: [],
  func: null,
  cur: null,
  ltab: "functions",
  ctab: "listing",
  hist: [],
  hpos: -1,
  toast: null,
  busy: null,
  pipelineOpen: false,
  prompt: null,
  openDialog: false,
  workspace: null,
  workspaceDialog: false,
  settingsDialog: false,
  aboutDialog: false,
  pkg: null,
  pkgDialog: false,
  rev: 0,
  vulns: null,
  vulnsBusy: false,
  vuln: null,

  async loadAll() {
    let info: Info;
    try {
      if ((await api.target()).kind === "sources") {
        // sources are a part of the open workspace, or were opened by themselves
        const [sources, workspace] = await Promise.all([api.sources(), api.workspace().catch(() => null)]);
        sourceRequest++;
        set({
          session: get().session + 1,
          sources,
          source: null,
          info: null,
          pkg: null,
          funcs: [],
          syms: null,
          strings: [],
          func: null,
          cur: null,
          hist: [],
          hpos: -1,
          openDialog: false,
          workspace,
          workspaceDialog: false,
          vulns: null,
          vuln: null,
          ltab: "files",
        });
        const first = sources.files.find(f => f.kind === "script");
        if (first) await get().openSource(first.path);
        return;
      }
      info = await api.info();
    } catch {
      set({ info: null, sources: null, source: null, openDialog: true });
      return;
    }
    const [funcs, syms, strings, pkg] = await Promise.all([
      api.functions(),
      api.symbols(),
      api.strings(),
      api.package().catch(() => null),
    ]);
    set({
      session: get().session + 1,
      info,
      sources: null,
      source: null,
      ltab: get().ltab === "files" ? "functions" : get().ltab,
      pkg,
      funcs,
      syms,
      strings,
      func: null,
      cur: null,
      hist: [],
      hpos: -1,
      openDialog: false,
      vulns: null,
      vuln: null,
    });
    const entry =
      funcs.find(f => f.name === "main" || f.name === "_main") ?? funcs.find(f => f.addr === info.entry) ?? funcs[0];
    if (entry) await get().go(entry.addr);
    else if (info.sections.length) await get().go(info.sections[0].addr);
  },

  async scanVulns() {
    if (get().vulnsBusy) return;
    set({ vulnsBusy: true });
    try {
      const { session } = get();
      const vulns = await api.vulns();
      // another file was opened meanwhile
      if (get().session !== session) return;
      set({ vulns, vuln: null });
      const { sources, source } = get();
      // the scan read the files again, and they had changed
      if (sources && vulns.revision !== sources.revision) {
        const tree = await api.sources();
        if (get().session !== session) return;
        set({ sources: tree });
        if (source && tree.files.some(f => f.path === source.path)) await get().openSource(source.path);
        else set({ source: null });
      }
    } catch (e) {
      get().showToast(i18n.t("vulns.failed", { message: (e as Error).message }), 5000);
    } finally {
      set({ vulnsBusy: false });
    }
  },
  selectVuln(vuln) {
    set({ vuln });
  },
  async openSource(path, line) {
    const { source, sources, session } = get();
    const request = ++sourceRequest;
    if (source?.path === path && source.revision === sources?.revision) {
      set({ source: { ...source, line } });
      return;
    }
    try {
      const text = await api.sourceText(path);
      if (request !== sourceRequest || get().session !== session) return;
      set({ source: { ...text, line } });
      // another client of the service scanned the tree, and the files had changed
      if (text.revision !== get().sources?.revision) {
        set({ sources: await api.sources(), vulns: null, vuln: null });
        get().showToast(i18n.t("sources.changed"), 5000);
      }
    } catch (e) {
      get().showToast((e as Error).message, 5000);
    }
  },

  async go(addr, push = true) {
    addr = hex(addr);
    let r;
    try {
      r = await api.resolve(addr);
    } catch (e) {
      get().showToast((e as Error).message);
      return;
    }
    if (!r.mapped && !r.func) {
      get().showToast(i18n.t("prompt.unmapped", { addr }));
      return;
    }
    if (push) {
      const hist = get().hist.slice(0, get().hpos + 1);
      // remember where we jumped from, so "back" returns to that exact line
      const here = get().cur;
      if (here && hist.length) hist[hist.length - 1] = here;
      hist.push(addr);
      set({ hist, hpos: hist.length - 1 });
    }
    if (r.func) {
      const f = get().func;
      const func = f && f.addr === r.func ? f : await api.func(r.func);
      set({ func, cur: addr, ctab: get().ctab === "hex" ? "listing" : get().ctab });
    } else {
      set({ cur: addr, ctab: "hex" });
    }
  },
  back() {
    const { hpos, hist } = get();
    if (hpos > 0) {
      set({ hpos: hpos - 1 });
      get().go(hist[hpos - 1], false);
    }
  },
  fwd() {
    const { hpos, hist } = get();
    if (hpos < hist.length - 1) {
      set({ hpos: hpos + 1 });
      get().go(hist[hpos + 1], false);
    }
  },
  select(addr) {
    set({ cur: addr });
  },
  setLTab(ltab) {
    set({ ltab });
  },
  setCTab(ctab) {
    set({ ctab });
  },

  async refresh() {
    const f = get().func;
    const [info, funcs, func] = await Promise.all([
      api.info(),
      api.functions(),
      f ? api.func(f.addr) : Promise.resolve(null),
    ]);
    set({ info, funcs, func, rev: get().rev + 1 });
  },
  showToast(msg, ms = 2400) {
    clearTimeout(toastTimer);
    set({ toast: msg });
    toastTimer = setTimeout(() => set({ toast: null }), ms);
  },
  ask(title, value = "", hint = "") {
    return new Promise(resolve =>
      set({
        prompt: {
          title,
          value,
          hint,
          resolve: v => {
            set({ prompt: null });
            resolve(v);
          },
        },
      }),
    );
  },

  async editFunction(defined) {
    const { cur, func } = get();
    const target = defined ? cur : func?.addr;
    if (!target) return;
    get().setBusy(i18n.t(defined ? "function.defining" : "function.undefining", { addr: target }));
    try {
      const r = defined ? await api.defineFunction(target) : await api.undefineFunction(target);
      await get().loadAll();
      get().showToast(i18n.t("function.edited", { passes: r.reran.join(", ") || "-" }), 3500);
    } catch (e) {
      get().showToast((e as Error).message, 5000);
    } finally {
      get().setBusy(null);
    }
  },
  async renameAt() {
    const { cur, func } = get();
    if (!cur) return;
    const ins = findInsn(func, cur);
    // rename what the instruction points at; otherwise the label/function here
    let target = cur;
    if (ins?.t) target = ins.t;
    else if (func && func.addr !== cur && !func.blocks.some(b => b.start === cur)) target = func.addr;
    const current = target === func?.addr ? (func.name ?? "") : ins?.t === target ? (ins.tn ?? "") : "";
    const v = await get().ask(i18n.t("prompt.rename", { target }), current, i18n.t("prompt.restoreHint"));
    if (v === null) return;
    try {
      await api.rename(target, v);
    } catch (e) {
      get().showToast((e as Error).message);
      return;
    }
    await get().refresh();
  },
  async renameVar(slot, current) {
    const { func } = get();
    if (!func) return;
    const v = await get().ask(i18n.t("prompt.renameVariable", { slot }), current, i18n.t("prompt.restoreHint"));
    if (v === null) return;
    try {
      await api.renameVar(func.addr, slot, v);
    } catch (e) {
      get().showToast((e as Error).message);
      return;
    }
    await get().refresh();
  },
  async editStruct(struct, what, field) {
    const { func } = get();
    if (!func) return;
    const current = !field ? struct : what === "type" ? field.type : field.name;
    const title = !field
      ? i18n.t("prompt.renameStruct", { name: struct })
      : i18n.t(what === "type" ? "prompt.fieldType" : "prompt.renameField", { name: struct, field: field.name });
    const v = await get().ask(title, current, i18n.t(what === "type" ? "prompt.fieldTypeHint" : "prompt.restoreHint"));
    if (v === null || v === current) return;
    try {
      await api.editStruct(func.addr, { struct, offset: field?.offset, [what]: v });
    } catch (e) {
      get().showToast((e as Error).message);
      return;
    }
    await get().refresh();
  },
  async addStructField(struct) {
    const { func, ask, showToast } = get();
    if (!func) return;
    const input = await ask(i18n.t("prompt.fieldOffset", { name: struct }), "", i18n.t("prompt.fieldOffsetHint"));
    if (input === null) return;
    const text = input.trim();
    const offset = Number(text);
    if (!/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(text) || !Number.isSafeInteger(offset)) {
      showToast(i18n.t("prompt.invalidFieldOffset"));
      return;
    }
    const name = await ask(i18n.t("prompt.newFieldName", { name: struct }), "");
    if (name === null) return;
    const type = await ask(
      i18n.t("prompt.fieldType", { name: struct, field: name }),
      "",
      i18n.t("prompt.newFieldTypeHint"),
    );
    if (type === null || get().func?.addr !== func.addr) return;
    try {
      await api.editStruct(func.addr, { struct, offset, name, type, add: true });
    } catch (e) {
      showToast((e as Error).message);
      return;
    }
    await get().refresh();
  },
  async commentAt() {
    const { cur, func } = get();
    if (!cur) return;
    const ins = findInsn(func, cur);
    const v = await get().ask(
      i18n.t("prompt.comment", { addr: cur }),
      ins?.c ?? (cur === func?.addr ? (func.comment ?? "") : ""),
      i18n.t("prompt.deleteHint"),
    );
    if (v === null) return;
    await api.comment(cur, v);
    await get().refresh();
  },
  async gotoPrompt() {
    const v = await get().ask(i18n.t("prompt.goTo"), "", i18n.t("prompt.goHint"));
    if (!v) return;
    try {
      const r = await api.resolve(v);
      await get().go(r.addr);
    } catch (e) {
      get().showToast((e as Error).message);
    }
  },
  setPipelineOpen(pipelineOpen) {
    set({ pipelineOpen });
  },
  setBusy(busy) {
    set({ busy });
  },
  setOpenDialog(openDialog) {
    set({ openDialog });
  },
  setWorkspace(workspace) {
    set({ workspace, workspaceDialog: false });
  },
  setPkgDialog(pkgDialog) {
    set({ pkgDialog });
  },
  async openPackageEntry(entry) {
    get().setBusy(entry ?? get().pkg?.name ?? "");
    try {
      await api.selectPackageEntry(entry);
      set({ pkgDialog: false });
      await get().loadAll();
    } catch (e) {
      get().showToast((e as Error).message, 5000);
    } finally {
      get().setBusy(null);
    }
  },
  setWorkspaceDialog(workspaceDialog) {
    set({ workspaceDialog });
  },
  setSettingsDialog(settingsDialog) {
    set({ settingsDialog });
  },
  setAboutDialog(aboutDialog) {
    set({ aboutDialog });
  },
}));
