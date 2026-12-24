import { useState } from "react";
import { useTranslation } from "react-i18next";
import { isTauri } from "../api";
import { useOpener } from "../hooks";
import { useStore } from "../store";
import type { RawOptions } from "../types";

const ARCHES = ["x86", "x86_64", "arm", "thumb", "arm64", "mips", "mips64", "ppc", "ppc64", "riscv32", "riscv64"];

export function OpenDialog() {
  const { t } = useTranslation();
  const { info, sources, setOpenDialog, workspace } = useStore();
  const canClose = info || sources;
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

  const browseFolder = async () => {
    const { open: pick } = await import("@tauri-apps/plugin-dialog");
    const path = await pick({ multiple: false, directory: true, title: t("open.folder") });
    if (typeof path === "string") await open({ path, folder: true });
  };

  return (
    <div className="overlay" onClick={e => e.target === e.currentTarget && canClose && setOpenDialog(false)}>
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
        {isTauri && (
          <div className="dim">
            <a onClick={browseFolder}>{t("open.folder")}</a> {t("open.folderNote")}
          </div>
        )}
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
          {canClose && <button onClick={() => setOpenDialog(false)}>{t("common.close")}</button>}
        </div>
      </div>
    </div>
  );
}
