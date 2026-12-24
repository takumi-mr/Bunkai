import { useState } from "react";
import { useTranslation } from "react-i18next";
import logo from "../../src-tauri/icons/64x64.png";
import { api, isTauri } from "../api";
import { LANGUAGES, setLanguage, type Language } from "../i18n";
import { useEmu } from "../emu/store";
import { useStore } from "../store";

export function Header() {
  const { t, i18n } = useTranslation();
  const {
    info,
    sources,
    back,
    fwd,
    go,
    showToast,
    setOpenDialog,
    setWorkspaceDialog,
    setSettingsDialog,
    setAboutDialog,
    setWorkspace,
    loadAll,
    setBusy,
    setPipelineOpen,
    workspace,
    refresh,
    pkg,
    setPkgDialog,
    openPackageEntry,
  } = useStore();
  const [q, setQ] = useState("");
  const emu = useEmu();

  const switchFile = async (id: string) => {
    setBusy(id);
    try {
      setWorkspace(await api.selectWorkspaceFile(id));
      await loadAll();
    } catch (e) {
      showToast((e as Error).message, 5000);
    } finally {
      setBusy(null);
    }
  };

  const exportProject = async () => {
    if (!info) return;
    if (isTauri) {
      const { save } = await import("@tauri-apps/plugin-dialog");
      const path = await save({
        defaultPath: "project.bunkai.json",
        filters: [{ name: t("header.annotationFile"), extensions: ["json"] }],
      });
      if (path) {
        await api.projectSave(path);
        showToast(t("header.saved"));
      }
    } else {
      location.href = api.exportUrl;
    }
  };
  const importProject = async () => {
    if (!info) return;
    if (isTauri) {
      const { open } = await import("@tauri-apps/plugin-dialog");
      const path = await open({ filters: [{ name: t("header.annotationFile"), extensions: ["json"] }] });
      if (typeof path === "string") {
        await api.projectLoad(path);
        await refresh();
        showToast(t("header.loaded"));
      }
    } else {
      const inp = document.createElement("input");
      inp.type = "file";
      inp.accept = ".json";
      inp.onchange = async () => {
        const f = inp.files?.[0];
        if (!f) return;
        try {
          await api.importAnnotations(JSON.parse(await f.text()));
          await refresh();
          showToast(t("header.loaded"));
        } catch {
          showToast(t("header.importFailed"));
        }
      };
      inp.click();
    }
  };

  return (
    <header>
      <span className="logo">
        <img src={logo} alt="" width={22} height={22} />
        Bunkai
      </span>
      {workspace && workspace.files.length > 0 && (
        <select
          className="files"
          title={t("header.files")}
          aria-label={t("header.files")}
          value={workspace.current ?? ""}
          onChange={e => e.target.value && switchFile(e.target.value)}
        >
          {!workspace.current && <option value="">—</option>}
          {workspace.files.map(f => (
            <option key={f.id} value={f.id} disabled={f.role === "debug"}>
              {t(`header.role.${f.role as "binary" | "library" | "debug" | "source"}`)} {f.id}
            </option>
          ))}
        </select>
      )}
      {pkg && (
        <>
          <select
            className="files"
            title={t("package.parts")}
            aria-label={t("package.parts")}
            value={pkg.current ?? ""}
            onChange={e => openPackageEntry(e.target.value || null)}
          >
            <option value="">{t("package.whole")}</option>
            {pkg.entries
              .filter(e => e.kind === "dex" || e.kind === "native")
              .map(e => (
                <option key={e.name} value={e.name}>
                  {e.name}
                </option>
              ))}
          </select>
          <button title={t("package.title")} onClick={() => setPkgDialog(true)}>
            {t("package.button")}
          </button>
        </>
      )}
      <span className="file">
        {info
          ? `${info.path.split(/[\\/]/).pop()} — ${info.format.toUpperCase()} ${info.arch} ${info.bits}-bit ${info.endian}`
          : sources
            ? t("header.sources", { name: sources.path.split(/[\\/]/).findLast(Boolean), count: sources.files.length })
            : t("header.noFile")}
      </span>
      <span className="sp" />
      <button disabled={!info} title={t("header.back")} onClick={back}>
        ◀
      </button>
      <button disabled={!info} title={t("header.forward")} onClick={fwd}>
        ▶
      </button>
      <input
        className="goto"
        disabled={!info}
        placeholder={t("header.goPlaceholder")}
        value={q}
        onChange={e => setQ(e.target.value)}
        onKeyDown={async e => {
          if (e.key !== "Enter") return;
          try {
            const r = await api.resolve(q);
            await go(r.addr);
            (e.target as HTMLInputElement).blur();
          } catch (er) {
            showToast((er as Error).message);
          }
        }}
      />
      <button
        className={emu.open ? "on" : ""}
        disabled={!info}
        title={t("header.emulatorTitle")}
        onClick={() => emu.toggle()}
      >
        {t("header.emulator")}
      </button>
      {isTauri && (
        <button title={workspace?.path} onClick={() => setWorkspaceDialog(true)}>
          {t("header.workspace")}
        </button>
      )}
      <button title={t("pipeline.openTitle")} onClick={() => setPipelineOpen(true)}>
        {t("pipeline.title")}
      </button>
      <button onClick={() => setOpenDialog(true)}>{t(workspace ? "header.add" : "header.open")}</button>
      <button disabled={!info} onClick={importProject} title={t("header.importTitle")}>
        {t("header.import")}
      </button>
      <button disabled={!info} onClick={exportProject} title={t("header.exportTitle")}>
        {t("header.export")}
      </button>
      <button onClick={() => showToast(t("header.help"), 6000)}>?</button>
      <button title={t("settings.title")} aria-label={t("settings.title")} onClick={() => setSettingsDialog(true)}>
        {t("header.settings")}
      </button>
      <button title={t("about.title")} aria-label={t("about.title")} onClick={() => setAboutDialog(true)}>
        {t("header.about")}
      </button>
      <select
        value={i18n.language}
        title={t("header.language")}
        aria-label={t("header.language")}
        onChange={e => setLanguage(e.target.value as Language)}
      >
        {Object.entries(LANGUAGES).map(([id, name]) => (
          <option key={id} value={id}>
            {name}
          </option>
        ))}
      </select>
    </header>
  );
}
