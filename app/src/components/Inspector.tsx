import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import { useStore } from "../store";
import type { Xrefs } from "../types";

export function Inspector() {
  const { t, i18n } = useTranslation();
  const { info, func, cur, go, rev, refresh, showToast } = useStore();
  const resolve = async (addr: string, accept: boolean, slot?: string) => {
    try {
      await api.resolveSuggestion(addr, accept, slot);
    } catch (e) {
      showToast((e as Error).message);
      return;
    }
    await refresh();
  };
  const [xr, setXr] = useState<Xrefs | null>(null);
  useEffect(() => {
    if (cur)
      api
        .xrefs(cur)
        .then(setXr)
        .catch(() => setXr(null));
  }, [cur, rev]);
  if (!info)
    return (
      <section className="panel">
        <div className="tabs">
          <div className="tab on">{t("tabs.inspector")}</div>
        </div>
      </section>
    );
  const compiler = info.compiler;
  const version = compiler?.version;
  const compilerVersion =
    version?.kind === "exact"
      ? version.value
      : version?.kind === "range"
        ? version.before
          ? t("inspector.versionRange", { first: version.first, before: version.before })
          : t("inspector.versionAtLeast", { first: version.first })
        : t("inspector.versionUnknown");
  const abiNames: Record<string, string> = {
    go: t("inspector.abiGo"),
    "go-stack": t("inspector.abiGoStack"),
    sysv: "System V AMD64",
    win64: "Microsoft x64",
    aapcs64: "AAPCS64",
    riscv: "RISC-V",
  };
  return (
    <section className="panel">
      <div className="tabs">
        <div className="tab on">{t("tabs.inspector")}</div>
      </div>
      <div className="side">
        {xr && (
          <>
            <h3>{t("inspector.referencesTo", { target: xr.name ?? xr.addr, count: xr.xrefs.length })}</h3>
            {xr.xrefs.length === 0 && <div className="dim">{t("inspector.none")}</div>}
            {xr.xrefs.map(r => (
              <div key={r.from + r.kind} className="it" onClick={() => go(r.from)}>
                <span className="k">{r.kind}</span> <span className="a">{r.from}</span>{" "}
                <span className="n">{r.func_name}</span> <span className="k">{r.text}</span>
              </div>
            ))}
          </>
        )}
        {func && (
          <>
            <h3>{t("inspector.function")}</h3>
            <div className="kv">
              <div>{t("inspector.name")}</div>
              <div className={func.prov ? "prov" : ""}>
                {func.name}
                {func.prov ? "?" : ""}
              </div>
              <div>{t("inspector.addr")}</div>
              <div>{func.addr}</div>
              <div>{t("inspector.size")}</div>
              <div>{func.size}</div>
              <div>{t("inspector.blocks")}</div>
              <div>{func.blocks.length}</div>
            </div>
            {func.prov && (
              <div className="sugg">
                <div>
                  <span className="k">{t("inspector.aiName")}</span> <b>{func.prov.name}</b>{" "}
                  <span className="k">{Math.round(func.prov.confidence * 100)}%</span>
                </div>
                {func.prov.reason && <div className="dim">{func.prov.reason}</div>}
                <div>
                  <button onClick={() => resolve(func.addr, true)}>{t("common.accept")}</button>{" "}
                  <button onClick={() => resolve(func.addr, false)}>{t("common.reject")}</button>
                </div>
              </div>
            )}
            {func.vars.length > 0 && (
              <>
                <h3>{t("inspector.aiVariables")}</h3>
                {func.vars.map(v => (
                  <div key={v.slot} className="it" title={v.reason}>
                    <span className="a">{v.slot}</span> <span className="n prov">{v.name}?</span>{" "}
                    <span className="k">{Math.round(v.confidence * 100)}%</span>{" "}
                    <button className="mini" onClick={() => resolve(func.addr, true, v.slot)}>
                      ✓
                    </button>{" "}
                    <button className="mini" onClick={() => resolve(func.addr, false, v.slot)}>
                      ✕
                    </button>
                  </div>
                ))}
              </>
            )}
            <h3>{t("inspector.calls", { count: func.callees.length })}</h3>
            {func.callees.map(c => (
              <div key={c.addr} className="it" onClick={() => go(c.addr)}>
                <span className="n">{c.name ?? c.addr}</span> <span className="a">{c.addr}</span>
              </div>
            ))}
            <h3>{t("inspector.calledBy", { count: func.callers.length })}</h3>
            {func.callers.map(c => (
              <div key={c.addr} className="it" onClick={() => go(c.addr)}>
                <span className="n">{c.name ?? c.addr}</span> <span className="a">{c.addr}</span>
              </div>
            ))}
          </>
        )}
        <h3>{t("inspector.program")}</h3>
        <div className="kv">
          <div>{t("inspector.format")}</div>
          <div>{info.format}</div>
          <div>{t("inspector.arch")}</div>
          <div>
            {info.arch} ({info.bits}-bit {info.endian})
          </div>
          {compiler && (
            <>
              <div>{t("inspector.compiler")}</div>
              <div>{compiler.toolchain}</div>
              <div>{t("inspector.compilerVersion")}</div>
              <div>{compilerVersion}</div>
            </>
          )}
          {info.decompile_abi && (
            <>
              <div>{t("inspector.decompileAbi")}</div>
              <div>{abiNames[info.decompile_abi] ?? info.decompile_abi}</div>
            </>
          )}
          <div>{t("inspector.entry")}</div>
          <div>
            <span className="tok addr" onClick={() => go(info.entry)}>
              {info.entry}
            </span>
          </div>
          <div>{t("inspector.base")}</div>
          <div>{info.base}</div>
          <div>{t("inspector.size")}</div>
          <div>{t("inspector.bytes", { value: info.file_size.toLocaleString(i18n.language) })}</div>
          <div>{t("inspector.functions")}</div>
          <div>{info.counts.functions}</div>
          <div>{t("inspector.imports")}</div>
          <div>{info.counts.imports}</div>
          <div>{t("inspector.strings")}</div>
          <div>{info.counts.strings}</div>
          <div>{t("inspector.project")}</div>
          <div>{t(info.persistent ? "inspector.savedToDisk" : "inspector.inMemory")}</div>
        </div>
        {info.libraries.length > 0 && (
          <>
            <h3>{t("inspector.libraries")}</h3>
            {info.libraries.map(l => (
              <div key={l} className="it">
                {l}
              </div>
            ))}
          </>
        )}
      </div>
    </section>
  );
}
