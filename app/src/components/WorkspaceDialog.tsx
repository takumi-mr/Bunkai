import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import { useOpener } from "../hooks";
import { useStore } from "../store";
import type { Workspace } from "../types";

/** The list the app kept in the browser's storage before it had settings of its own. */
const LEGACY_KEY = "bunkai.recentWorkspaces";

function legacy(): string[] {
  try {
    return JSON.parse(localStorage.getItem(LEGACY_KEY) ?? "[]") as string[];
  } catch {
    return [];
  }
}

/** The first screen of the desktop app: pick a workspace or make one. */
export function WorkspaceDialog() {
  const { t } = useTranslation();
  const { info, sources, workspaceDialog, setWorkspace, setWorkspaceDialog, loadAll, showToast, setBusy } = useStore();
  const [paths, setPaths] = useState<string[]>([]);
  const openTarget = useOpener();
  const canClose = (info || sources) && workspaceDialog;

  // the list lives in the app's settings; an older list in local storage is moved there once
  useEffect(() => {
    void (async () => {
      try {
        let settings = await api.settings();
        if (!settings) return;
        const old = legacy();
        if (old.length > 0) {
          const merged = [...settings.recent_workspaces, ...old.filter(p => !settings!.recent_workspaces.includes(p))];
          settings = await api.saveSettings({ ...settings, recent_workspaces: merged });
        }
        localStorage.removeItem(LEGACY_KEY);
        setPaths(settings.recent_workspaces);
      } catch {
        // without settings the list is just empty
      }
    })();
  }, []);

  const enter = async (path: string, make: boolean) => {
    setBusy(path);
    try {
      const w: Workspace = make ? await api.createWorkspace(path) : await api.openWorkspace(path);
      setWorkspace(w);
      await loadAll(); // shows the file dialog when the workspace has no binary yet
    } catch (e) {
      showToast(t("workspace.failed", { message: (e as Error).message }), 5000);
      // a workspace that cannot be opened is dropped from the list
      void api
        .settings()
        .then(c => c && api.saveSettings({ ...c, recent_workspaces: c.recent_workspaces.filter(p => p !== path) }))
        .then(c => c && setPaths(c.recent_workspaces))
        .catch(() => {});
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

  const pickSources = async () => {
    const { open } = await import("@tauri-apps/plugin-dialog");
    const path = await open({ directory: true, multiple: false, title: t("open.folder") });
    if (typeof path === "string") await openTarget({ path, folder: true });
  };

  return (
    <div className="overlay" onClick={e => e.target === e.currentTarget && canClose && setWorkspaceDialog(false)}>
      <div className="card">
        <h2>{t("workspace.title")}</h2>
        <div className="dim">{t("workspace.lead")}</div>
        <div className="row2">
          <button onClick={() => pick(true)}>{t("workspace.create")}</button>
          <button onClick={() => pick(false)}>{t("workspace.open")}</button>
        </div>
        <div className="dim">
          <a onClick={pickSources}>{t("open.folder")}</a> {t("workspace.sourcesNote")}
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
          {canClose && <button onClick={() => setWorkspaceDialog(false)}>{t("common.close")}</button>}
        </div>
      </div>
    </div>
  );
}
