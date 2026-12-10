import { useState } from "react";
import { api, isTauri } from "../api";
import { useStore } from "../store";

export function Header() {
  const { info, back, fwd, go, showToast, setOpenDialog, refresh } = useStore();
  const [q, setQ] = useState("");

  const exportProject = async () => {
    if (!info) return;
    if (isTauri) {
      const { save } = await import("@tauri-apps/plugin-dialog");
      const path = await save({ defaultPath: "project.bunkai.json", filters: [{ name: "Bunkai project", extensions: ["json"] }] });
      if (path) { await api.projectSave(path); showToast("project saved"); }
    } else {
      location.href = "/api/project";
    }
  };
  const importProject = async () => {
    if (!info) return;
    if (isTauri) {
      const { open } = await import("@tauri-apps/plugin-dialog");
      const path = await open({ filters: [{ name: "Bunkai project", extensions: ["json"] }] });
      if (typeof path === "string") { await api.projectLoad(path); await refresh(); showToast("project loaded"); }
    } else {
      const inp = document.createElement("input");
      inp.type = "file";
      inp.accept = ".json";
      inp.onchange = async () => {
        const f = inp.files?.[0];
        if (!f) return;
        const r = await fetch("/api/project", { method: "POST", headers: { "content-type": "application/json" }, body: await f.text() });
        if (r.ok) { await refresh(); showToast("project loaded"); } else showToast("import failed");
      };
      inp.click();
    }
  };

  return (
    <header>
      <span className="logo">◆ Bunkai</span>
      <span className="file">{info ? `${info.path.split(/[\\/]/).pop()} — ${info.format.toUpperCase()} ${info.arch} ${info.bits}-bit ${info.endian}` : "no file"}</span>
      <span className="sp" />
      <button title="Back (Esc)" onClick={back}>◀</button>
      <button title="Forward" onClick={fwd}>▶</button>
      <input className="goto" placeholder="Go to address / name  (G)" value={q} onChange={e => setQ(e.target.value)}
        onKeyDown={async e => {
          if (e.key !== "Enter") return;
          try { const r = await api.resolve(q); await go(r.addr); (e.target as HTMLInputElement).blur(); } catch (er) { showToast((er as Error).message); }
        }} />
      <button onClick={() => setOpenDialog(true)}>Open…</button>
      <button onClick={importProject} title="Load annotations">Import</button>
      <button onClick={exportProject} title="Save annotations">Export</button>
      <button onClick={() => showToast("G: go to · N: rename · ; : comment · Space: listing/graph · Enter/dbl-click: follow · Esc: back · ↑↓: move", 6000)}>?</button>
    </header>
  );
}
