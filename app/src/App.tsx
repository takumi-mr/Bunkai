import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, isTauri } from "./api";
import { CallGraph } from "./components/CallGraph";
import { FunctionGraph } from "./components/FunctionGraph";
import { Header } from "./components/Header";
import { HexView } from "./components/HexView";
import { Inspector } from "./components/Inspector";
import { DecompileView } from "./components/DecompileView";
import { EmuPanel } from "./components/EmuPanel";
import { useEmu } from "./emu/store";
import { PythonConsole } from "./components/PythonConsole";
import { Listing } from "./components/Listing";
import { OpenDialog } from "./components/OpenDialog";
import { useOpener } from "./hooks";
import { PackageDialog } from "./components/PackageDialog";
import { AboutDialog } from "./components/AboutDialog";
import { SettingsDialog } from "./components/SettingsDialog";
import { WorkspaceDialog } from "./components/WorkspaceDialog";
import { PipelineBadge, PipelineOverlay } from "./components/PipelineView";
import { PromptModal } from "./components/PromptModal";
import { SourcePanel } from "./components/SourcePanel";
import { SourceView } from "./components/SourceView";
import { SymbolPanel } from "./components/SymbolPanel";
import { findInsn } from "./insn";
import { useStore, type CenterTab } from "./store";

const CTABS: CenterTab[] = ["listing", "decompile", "graph", "callgraph", "hex", "python"];

function Splitter({ onDrag }: { onDrag: (x: number) => void }) {
  return (
    <div
      className="splitter"
      onMouseDown={e => {
        e.preventDefault();
        const mv = (ev: MouseEvent) => onDrag(ev.clientX);
        const up = () => {
          window.removeEventListener("mousemove", mv);
          window.removeEventListener("mouseup", up);
        };
        window.addEventListener("mousemove", mv);
        window.addEventListener("mouseup", up);
      }}
    />
  );
}

let started = false;

export default function App() {
  const { t } = useTranslation();
  const s = useStore();
  const open = useOpener();
  const emuOpen = useEmu(e => e.open);
  const [lw, setLw] = useState(320);
  const [rw, setRw] = useState(310);

  // startup: file from the command line (desktop) or the server's current file
  useEffect(() => {
    if (started) return;
    started = true;
    (async () => {
      const f = await api.startupFile().catch(() => null);
      if (f) await open({ path: f });
      else {
        // a workspace that is open already (the page was reloaded)
        const w = await api.workspace().catch(() => null);
        if (w) useStore.getState().setWorkspace(w);
        await useStore.getState().loadAll();
      }
    })();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // drag & drop files onto the window
  useEffect(() => {
    if (isTauri) {
      let unlisten: (() => void) | undefined;
      import("@tauri-apps/api/webview").then(({ getCurrentWebview }) =>
        getCurrentWebview()
          .onDragDropEvent(ev => {
            if (ev.payload.type === "drop" && ev.payload.paths[0]) open({ path: ev.payload.paths[0] });
          })
          .then(u => (unlisten = u)),
      );
      return () => unlisten?.();
    }
    const over = (e: DragEvent) => e.preventDefault();
    const drop = (e: DragEvent) => {
      if ((e.target as HTMLElement).closest(".dz")) return;
      e.preventDefault();
      const f = e.dataTransfer?.files[0];
      if (f) open({ file: f });
    };
    document.addEventListener("dragover", over);
    document.addEventListener("drop", drop);
    return () => {
      document.removeEventListener("dragover", over);
      document.removeEventListener("drop", drop);
    };
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // keyboard shortcuts (Ghidra / IDA style)
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const st = useStore.getState();
      if (
        (e.target instanceof Element &&
          e.target.closest("input, textarea, select, [contenteditable], .python-console")) ||
        st.prompt ||
        // the keys act on a program
        st.sources
      )
        return;
      const k = e.key;
      // emulator: F7 step (Shift: back), Shift+F9 back to a breakpoint, F10 step over, F11 step out, F8 pause, F9 run
      if ((k === "F7" || k === "F8" || k === "F9" || k === "F10" || k === "F11") && useEmu.getState().open) {
        e.preventDefault();
        const emu = useEmu.getState();
        if (k === "F7" && e.shiftKey) emu.back();
        else if (k === "F9" && e.shiftKey) emu.back(true);
        else if (k === "F7") emu.step();
        else if (k === "F10") emu.stepOver();
        else if (k === "F11") emu.stepOut();
        else if (k === "F8") emu.pause();
        else emu.run();
        return;
      }
      if (k === "g" || k === "G") {
        e.preventDefault();
        st.gotoPrompt();
      } else if (k === "n" || k === "N") {
        e.preventDefault();
        st.renameAt();
      } else if (k === "p" || k === "P") {
        e.preventDefault();
        st.editFunction(true);
      } else if (k === "u" || k === "U") {
        e.preventDefault();
        st.editFunction(false);
      } else if (k === ";" || k === "/") {
        e.preventDefault();
        st.commentAt();
      } else if (k === " ") {
        e.preventDefault();
        st.setCTab(st.ctab === "graph" ? "listing" : "graph");
      } else if (k === "Escape" || (k === "ArrowLeft" && e.altKey)) st.back();
      else if (k === "ArrowRight" && e.altKey) st.fwd();
      else if (k === "Enter") {
        const ins = findInsn(st.func, st.cur);
        if (ins?.t) st.go(ins.t);
      } else if ((k === "ArrowDown" || k === "ArrowUp") && st.func) {
        const all = st.func.blocks.flatMap(b => b.insns).sort((a, b) => (BigInt(a.a) < BigInt(b.a) ? -1 : 1));
        const i = all.findIndex(x => x.a === st.cur);
        const n = all[Math.max(0, Math.min(all.length - 1, i + (k === "ArrowDown" ? 1 : -1)))];
        if (n) {
          e.preventDefault();
          st.select(n.a);
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <div id="app">
      <Header />
      {s.sources ? (
        <main style={{ gridTemplateColumns: `${lw}px 4px 1fr` }}>
          <SourcePanel />
          <Splitter onDrag={x => setLw(Math.max(160, x))} />
          <section className="panel">
            <SourceView />
          </section>
        </main>
      ) : (
        <main style={{ gridTemplateColumns: `${lw}px 4px 1fr 4px ${rw}px` }}>
          <SymbolPanel />
          <Splitter onDrag={x => setLw(Math.max(160, x))} />
          <section className="panel">
            <div className="tabs">
              {CTABS.map(tab => (
                <div key={tab} className={"tab" + (s.ctab === tab ? " on" : "")} onClick={() => s.setCTab(tab)}>
                  {t(`tabs.${tab}`)}
                </div>
              ))}
            </div>
            {s.ctab === "listing" && <Listing />}
            {s.ctab === "decompile" && <DecompileView />}
            {s.ctab === "graph" && <FunctionGraph />}
            {s.ctab === "callgraph" && <CallGraph />}
            {s.ctab === "hex" && <HexView />}
            <PythonConsole active={s.ctab === "python"} />
            {emuOpen && <EmuPanel />}
          </section>
          <Splitter onDrag={x => setRw(Math.max(160, window.innerWidth - x))} />
          <Inspector />
        </main>
      )}
      <footer>
        <span>{s.sources ? (s.source?.path ?? "—") : (s.cur ?? "—")}</span>
        <span>{s.func ? t("footer.inFunction", { name: s.func.name ?? s.func.addr }) : ""}</span>
        <span>{s.busy}</span>
        <PipelineBadge />
        <span className="sp" />
        <span>{t(isTauri ? "footer.desktop" : "footer.browser")}</span>
      </footer>
      {isTauri && (s.workspaceDialog || (s.openDialog && !s.workspace)) ? (
        <WorkspaceDialog />
      ) : (
        s.openDialog && <OpenDialog />
      )}
      {s.settingsDialog && <SettingsDialog />}
      {s.aboutDialog && <AboutDialog />}
      {s.pkgDialog && s.pkg && <PackageDialog />}
      <PromptModal />
      {s.toast && <div className="toast">{s.toast}</div>}
      <PipelineOverlay />
    </div>
  );
}
