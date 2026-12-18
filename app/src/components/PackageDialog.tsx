import { useTranslation } from "react-i18next";
import { useStore } from "../store";
import type { PackageComponent } from "../types";

const size = (n: number) => (n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MB` : `${Math.ceil(n / 1024)} KB`);

/** The Android package: its manifest, and which part of it is analysed. */
export function PackageDialog() {
  const { t } = useTranslation();
  const { pkg, funcs, info, go, setPkgDialog, openPackageEntry, showToast } = useStore();
  if (!pkg) return null;
  const m = pkg.manifest;

  // a component is a class of the DEX code: show its first method when that is what is open
  const show = (c: PackageComponent) => {
    const first = funcs.find(f => f.name?.startsWith(`${c.name}.`));
    if (!first) {
      showToast(t("package.noClass", { name: c.name }));
      return;
    }
    setPkgDialog(false);
    void go(first.addr);
  };
  const dexOpen = info?.arch === "dalvik";
  const flag = (label: string, value: boolean | null | undefined, badWhen: boolean) => (
    <>
      <dt>{label}</dt>
      <dd className={value == null ? "" : value === badWhen ? "bad" : "ok"}>
        {value == null ? t("package.unset") : String(value)}
      </dd>
    </>
  );

  return (
    <div className="overlay" onClick={e => e.target === e.currentTarget && setPkgDialog(false)}>
      <div className="card pkg">
        <h2>{pkg.name.split(/[\\/]/).pop()}</h2>
        {m ? (
          <>
            <dl>
              <dt>{t("package.package")}</dt>
              <dd>{m.package}</dd>
              <dt>{t("package.version")}</dt>
              <dd>
                {m.version_name ?? "—"} ({m.version_code ?? "—"})
              </dd>
              <dt>{t("package.sdk")}</dt>
              <dd>
                min {m.min_sdk ?? "—"} / target {m.target_sdk ?? "—"}
              </dd>
              {m.application && (
                <>
                  <dt>{t("package.application")}</dt>
                  <dd>{m.application}</dd>
                </>
              )}
              {flag("debuggable", m.debuggable, true)}
              {flag("allowBackup", m.allow_backup, true)}
              {flag("usesCleartextTraffic", m.uses_cleartext_traffic, true)}
            </dl>
            <h3>{t("package.permissions", { n: m.permissions.length })}</h3>
            <ul>
              {m.permissions.map(p => (
                <li key={p}>{p}</li>
              ))}
            </ul>
            <h3>{t("package.components", { n: m.components.length })}</h3>
            <ul>
              {m.components.map(c => (
                <li key={`${c.kind}:${c.name}`}>
                  <span className="dim">{c.kind}</span>
                  <span className="grow">
                    {dexOpen ? <a onClick={() => show(c)}>{c.name}</a> : c.name}
                    {c.permission && <span className="dim"> ({c.permission})</span>}
                  </span>
                  {c.exposed && <span className="tag exposed">{t("package.exposed")}</span>}
                  {c.launcher && <span className="tag launcher">{t("package.launcher")}</span>}
                </li>
              ))}
            </ul>
          </>
        ) : (
          <div className="dim">{t("package.noManifest", { message: pkg.manifest_error ?? "" })}</div>
        )}
        <h3>{t("package.entries")}</h3>
        <ul>
          <li className={pkg.current === null ? "cur" : ""}>
            <span className="grow">{t("package.whole")}</span>
            <button onClick={() => openPackageEntry(null)}>{t("package.open")}</button>
          </li>
          {pkg.entries.map(e => {
            const openable = e.kind === "dex" || e.kind === "native";
            return (
              <li key={e.name} className={pkg.current === e.name ? "cur" : ""}>
                <span className="dim">{e.kind}</span>
                <span className="grow">
                  {e.name}
                  {e.abi && <span className="dim"> ({e.abi})</span>}
                </span>
                <span className="dim">{size(e.size)}</span>
                {openable && <button onClick={() => openPackageEntry(e.name)}>{t("package.open")}</button>}
              </li>
            );
          })}
        </ul>
        <div className="row2 end">
          <button onClick={() => setPkgDialog(false)}>{t("common.close")}</button>
        </div>
      </div>
    </div>
  );
}
