import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, isTauri } from "../api";
import { LANGUAGES, type Language, setLanguage } from "../i18n";
import { useStore } from "../store";
import type { Settings } from "../types";

/** The largest number of recent workspaces the app keeps (the service enforces it too). */
const MAX_RECENT = 50;

/** Display language, the recent workspaces, and the files of the open workspace. */
export function SettingsDialog() {
  const { t, i18n } = useTranslation();
  const { workspace, setWorkspace, setSettingsDialog, loadAll, showToast, setBusy } = useStore();
  const [settings, setSettings] = useState<Settings | null>(null);

  useEffect(() => {
    if (isTauri) void api.settings().then(setSettings, () => setSettings(null));
  }, []);

  const fail = (e: unknown) => showToast(t("settings.failed", { message: (e as Error).message }), 5000);

  const save = async (next: Settings) => {
    try {
      setSettings(await api.saveSettings(next));
    } catch (e) {
      fail(e);
    }
  };

  const replace = async (id: string) => {
    const { open } = await import("@tauri-apps/plugin-dialog");
    const path = await open({ multiple: false, directory: false, title: t("settings.replaceTitle", { id }) });
    if (typeof path !== "string") return;
    setBusy(id);
    try {
      setWorkspace(await api.replaceInWorkspace(id, path));
      await loadAll();
      showToast(t("settings.replaced", { id }));
    } catch (e) {
      fail(e);
    } finally {
      setBusy(null);
    }
  };

  const remove = async (id: string) => {
    const { confirm } = await import("@tauri-apps/plugin-dialog");
    // the API tells no file a debug file belongs to, so the hint shows whenever there is one
    const hasDebug = workspace?.files.some(f => f.role === "debug" && f.id !== id);
    const isSource = workspace?.files.some(f => f.role === "source" && f.id === id);
    const text = isSource
      ? t("settings.removeSourceConfirm", { id })
      : t("settings.removeConfirm", { id }) + (hasDebug ? `\n${t("settings.removeDebug")}` : "");
    if (!(await confirm(text, { title: t("settings.remove"), kind: "warning" }))) return;
    setBusy(id);
    try {
      setWorkspace(await api.removeFromWorkspace(id));
      await loadAll();
      showToast(t("settings.removed", { id }));
    } catch (e) {
      fail(e);
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="overlay" onClick={e => e.target === e.currentTarget && setSettingsDialog(false)}>
      <div className="card settings">
        <h2>{t("settings.title")}</h2>

        <label className="row2">
          <span>{t("settings.language")}</span>
          <select value={i18n.language} onChange={e => setLanguage(e.target.value as Language)}>
            {Object.entries(LANGUAGES).map(([id, name]) => (
              <option key={id} value={id}>
                {name}
              </option>
            ))}
          </select>
        </label>

        {!isTauri && <div className="dim">{t("settings.desktopOnly")}</div>}

        {settings && (
          <>
            <h3>{t("settings.recent")}</h3>
            <label className="row2">
              <span>{t("settings.recentLimit")}</span>
              <input
                type="number"
                min={0}
                max={MAX_RECENT}
                value={settings.recent_limit}
                onChange={e => {
                  const n = Math.max(0, Math.min(MAX_RECENT, Math.floor(Number(e.target.value) || 0)));
                  void save({ ...settings, recent_limit: n });
                }}
              />
            </label>
            {settings.recent_workspaces.length === 0 ? (
              <div className="dim">{t("settings.recentEmpty")}</div>
            ) : (
              <ul className="files">
                {settings.recent_workspaces.map(p => (
                  <li key={p}>
                    <span title={p}>{p}</span>
                    <button
                      onClick={() =>
                        save({ ...settings, recent_workspaces: settings.recent_workspaces.filter(x => x !== p) })
                      }
                    >
                      {t("settings.forget")}
                    </button>
                  </li>
                ))}
              </ul>
            )}
            {settings.recent_workspaces.length > 1 && (
              <div className="row2 end">
                <button onClick={() => save({ ...settings, recent_workspaces: [] })}>{t("settings.forgetAll")}</button>
              </div>
            )}
          </>
        )}

        {isTauri && workspace && (
          <>
            <h3>{t("settings.files")}</h3>
            <div className="dim" title={workspace.path}>
              {workspace.path}
            </div>
            {workspace.files.length === 0 ? (
              <div className="dim">{t("settings.filesEmpty")}</div>
            ) : (
              <ul className="files">
                {workspace.files.map(f => (
                  <li key={f.id}>
                    <span title={f.path}>
                      {t(`header.role.${f.role as "binary" | "library" | "debug" | "source"}`)} {f.id}
                    </span>
                    {f.role !== "source" && <button onClick={() => replace(f.id)}>{t("settings.replace")}</button>}
                    <button onClick={() => remove(f.id)}>{t("settings.remove")}</button>
                  </li>
                ))}
              </ul>
            )}
          </>
        )}

        <div className="row2 end">
          <button onClick={() => setSettingsDialog(false)}>{t("common.close")}</button>
        </div>
      </div>
    </div>
  );
}
