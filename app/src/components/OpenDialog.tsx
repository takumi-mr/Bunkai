import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api, isTauri } from "../api";
import i18n from "../i18n";
import { useStore } from "../store";
import type { RawOptions } from "../types";

const ARCHES = ["x86", "x86_64", "arm", "thumb", "arm64", "mips", "mips64", "ppc", "ppc64", "riscv32", "riscv64"];

export function useOpener() {
  const { loadAll, showToast, setBusy, setWorkspace } = useStore();
  return async (src: { path: string } | { file: File }, raw: RawOptions = {}) => {
    const name = "path" in src ? src.path.split(/[\\/]/).pop() : src.file.name;
    setBusy(i18n.t("open.analyzing", { name }));
    try {
      if ("path" in src && useStore.getState().workspace) {
        // the file is copied into the workspace, where its libraries are looked for
        setWorkspace(await api.addToWorkspace(src.path, raw));
        showToast(i18n.t("open.added", { name }));
      } else {
        const r = "path" in src ? await api.openPath(src.path, raw) : await api.openFile(src.file, raw);
        showToast(i18n.t("open.opened", { name, count: r.functions }));
      }
      await loadAll();
    } catch (e) {
      const message = (e as Error).message;
      showToast(i18n.t(message === "cancelled" ? "open.cancelled" : "open.failed", { message, name }), 5000);
    } finally {
      setBusy(null);
    }
  };
}

export function OpenDialog() {
  const { t } = useTranslation();
  const { info, setOpenDialog, workspace } = useStore();
  const open = useOpener();
  const [over, setOver] = useState(false);
  const [raw, setRaw] = useState<RawOptions>({ arch: "", base: "0x0", big_endian: false });

  const browse = async () => {
    if (isTauri) {
      const { open: pick } = await import("@tauri-apps/plugin-dialog");
      const path = await pick({ multiple: false, directory: false });
      if (typeof path === "string") await open({ path }, raw);
    } else {
      const inp = document.createElement("input");
      inp.type = "file";
      inp.onchange = () => inp.files?.[0] && open({ file: inp.files[0] }, raw);
      inp.click();
    }
  };

  return (
    <div className="overlay" onClick={e => e.target === e.currentTarget && info && setOpenDialog(false)}>
      <div className="card">
        <h2>{t("open.title")}</h2>
        {workspace && <div className="dim">{t("open.into", { path: workspace.path })}</div>}
        <div
          className={"dz" + (over ? " over" : "")}
          onDragOver={e => {
            e.preventDefault();
            setOver(true);
          }}
          onDragLeave={() => setOver(false)}
          onDrop={e => {
            e.preventDefault();
            setOver(false);
            const f = e.dataTransfer.files[0];
            if (f) open({ file: f }, raw);
          }}
        >
          {t("open.drop")}
          <br />
          {t("open.or")} <a onClick={browse}>{t("open.browse")}</a>
        </div>
        <div className="row2">
          <label>{t("open.rawArch")}</label>
          <select value={raw.arch ?? ""} onChange={e => setRaw({ ...raw, arch: e.target.value })}>
            <option value="">{t("open.autoDetect")}</option>
            {ARCHES.map(a => (
              <option key={a}>{a}</option>
            ))}
          </select>
          <label>{t("open.base")}</label>
          <input
            value={raw.base ?? ""}
            onChange={e => setRaw({ ...raw, base: e.target.value })}
            style={{ width: 110 }}
          />
          <label>
            <input
              type="checkbox"
              checked={raw.big_endian}
              onChange={e => setRaw({ ...raw, big_endian: e.target.checked })}
            />{" "}
            {t("open.bigEndian")}
          </label>
        </div>
        <div className="row2 end">
          {info && <button onClick={() => setOpenDialog(false)}>{t("common.close")}</button>}
        </div>
      </div>
    </div>
  );
}
