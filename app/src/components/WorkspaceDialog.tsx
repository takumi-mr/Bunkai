import { useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import { useStore } from "../store";
import type { Workspace } from "../types";

const RECENT_KEY = "bunkai.recentWorkspaces";

function recent(): string[] {
  try {
    return JSON.parse(localStorage.getItem(RECENT_KEY) ?? "[]") as string[];
  } catch {
    return [];
  }
}

function remember(path: string) {
  localStorage.setItem(RECENT_KEY, JSON.stringify([path, ...recent().filter(p => p !== path)].slice(0, 8)));
}

/** The first screen of the desktop app: pick a workspace or make one. */
export function WorkspaceDialog() {
  const { t } = useTranslation();
  const { info, workspaceDialog, setWorkspace, setWorkspaceDialog, loadAll, showToast, setBusy } = useStore();
  const [paths, setPaths] = useState(recent);

  const enter = async (path: string, make: boolean) => {
    setBusy(path);
    try {
      const w: Workspace = make ? await api.createWorkspace(path) : await api.openWorkspace(path);
      remember(w.path);
      setWorkspace(w);
      await loadAll(); // shows the file dialog when the workspace has no binary yet
    } catch (e) {
      showToast(t("workspace.failed", { message: (e as Error).message }), 5000);
      setPaths(recent().filter(p => p !== path));
    } finally {
      setBusy(null);
    }
  };

  const pick = async (make: boolean) => {
    const { open } = await import("@tauri-apps/plugin-dialog");
    const path = await open({
      directory: true,
      multiple: false,
      title: t(make ? "workspace.create" : "workspace.open"),
    });
    if (typeof path === "string") await enter(path, make);
  };

  return (
    <div
      className="overlay"
      onClick={e => e.target === e.currentTarget && info && workspaceDialog && setWorkspaceDialog(false)}
    >
      <div className="card">
        <h2>{t("workspace.title")}</h2>
        <div className="dim">{t("workspace.lead")}</div>
        <div className="row2">
          <button onClick={() => pick(true)}>{t("workspace.create")}</button>
          <button onClick={() => pick(false)}>{t("workspace.open")}</button>
        </div>
        {paths.length > 0 && (
          <>
            <div className="dim">{t("workspace.recent")}</div>
            <ul className="recent">
              {paths.map(p => (
                <li key={p}>
                  <a onClick={() => enter(p, false)} title={p}>
                    {p}
                  </a>
                </li>
              ))}
            </ul>
          </>
        )}
        <div className="row2 end">
          {info && workspaceDialog && <button onClick={() => setWorkspaceDialog(false)}>{t("common.close")}</button>}
        </div>
      </div>
    </div>
  );
}
