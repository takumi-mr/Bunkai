import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import { usePipeline } from "../hooks";
import { useStore } from "../store";
import type { VulnFinding } from "../types";
import { big, bySeverity } from "../util";

const LEVELS = [0, 0.3, 0.5, 0.7, 0.9];

/** the place a finding is reported at: `name+0x10` */
const where = (f: VulnFinding) => {
  const at = f.location.addr ?? (f.location.span ? `${f.location.span.file}:${f.location.span.line}` : "");
  return f.location.func_name ? `${f.location.func_name}  ${at}` : at;
};

export function VulnPanel() {
  const { t } = useTranslation();
  const { vulns, vulnsBusy, scanVulns, vuln, selectVuln, go, sources, openSource } = useStore();
  const [min, setMin] = useState(0.5);
  const [cwe, setCwe] = useState("");
  const [q, setQ] = useState("");
  const [stopping, setStopping] = useState(false);
  // how far the scan is, from the pipeline of the service
  const state = usePipeline(vulnsBusy);
  const step = state?.nodes.find(n => n.id === "scan");
  const pct = step?.progress?.total ? Math.floor((100 * step.progress.done) / step.progress.total) : null;

  const cwes = useMemo(
    () =>
      [...new Set((vulns?.findings ?? []).map(f => f.cwe))].sort((a, b) => parseInt(a.slice(4)) - parseInt(b.slice(4))),
    [vulns],
  );

  // (the finding, its index in the report) by severity, then confidence, then address
  const shown = useMemo(() => {
    const needle = q.toLowerCase();
    return (vulns?.findings ?? [])
      .map((f, i) => ({ f, i }))
      .filter(
        ({ f }) =>
          f.confidence >= min &&
          (!cwe || f.cwe === cwe) &&
          (!needle ||
            f.message.toLowerCase().includes(needle) ||
            (f.location.func_name ?? "").toLowerCase().includes(needle) ||
            (f.location.span?.file ?? "").toLowerCase().includes(needle)),
      )
      .sort(
        (a, b) =>
          bySeverity(a.f, b.f) ||
          // the findings of sources have no address, and come in the order of files and lines
          (!a.f.location.addr && !b.f.location.addr ? a.i - b.i : 0) ||
          (big(a.f.location.addr ?? "0x0") < big(b.f.location.addr ?? "0x0") ? -1 : 1),
      );
  }, [vulns, min, cwe, q]);

  // the functions, or the files of a source tree, that the shown findings are in
  const places = useMemo(
    () => new Set(shown.map(({ f }) => f.location.func ?? f.location.addr ?? f.location.span?.file ?? "")).size,
    [shown],
  );
  const sel = vuln !== null ? vulns?.findings[vuln] : undefined;
  const rule = sel && vulns?.rules.find(r => r.id === sel.rule);

  const show = (f: VulnFinding) => {
    const { addr, span } = f.location;
    if (addr) void go(addr);
    else if (sources && span) void openSource(span.file, span.line);
  };
  const open = (i: number) => {
    selectVuln(i);
    show(vulns!.findings[i]);
  };

  return (
    <>
      <div className="vbar">
        <button
          disabled={vulnsBusy}
          title={t(sources ? "vulns.scanSourcesTitle" : "vulns.scanTitle")}
          onClick={() => {
            setStopping(false);
            void scanVulns().finally(() => setStopping(false));
          }}
        >
          {vulnsBusy
            ? pct != null
              ? t("vulns.scanningAt", { pct, done: step?.progress?.done, total: step?.progress?.total })
              : t("vulns.scanning")
            : t(vulns ? "vulns.rescan" : "vulns.scan")}
        </button>
        {vulnsBusy && (
          <button
            disabled={stopping}
            title={t("vulns.stopTitle")}
            onClick={() => {
              setStopping(true);
              api.cancelPipeline().catch(() => setStopping(false));
            }}
          >
            {t(stopping ? "vulns.stopping" : "vulns.stop")}
          </button>
        )}
        <select value={min} onChange={e => setMin(Number(e.target.value))}>
          {LEVELS.map(l => (
            <option key={l} value={l}>
              {t("vulns.minConfidence", { value: l.toFixed(1) })}
            </option>
          ))}
        </select>
        <select value={cwe} onChange={e => setCwe(e.target.value)}>
          <option value="">{t("vulns.allCwe")}</option>
          {cwes.map(c => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
      </div>
      {vulns && (
        <input className="filter" placeholder={t("vulns.filter")} value={q} onChange={e => setQ(e.target.value)} />
      )}
      {!vulns ? (
        <div className="empty">
          {vulnsBusy ? t("vulns.scanning") : t(sources ? "vulns.notScannedSources" : "vulns.notScanned")}
        </div>
      ) : (
        <>
          <div className="vsum">
            {sources
              ? t("vulns.summaryFiles", { count: shown.length, files: places })
              : t("vulns.summary", { count: shown.length, functions: places })}
          </div>
          {vulns.stopped && <div className="hint">{t("vulns.stopped", { count: vulns.analyzed_functions })}</div>}
          <div className="list vlist">
            {shown.length === 0 && <div className="empty">{t("vulns.none")}</div>}
            {shown.map(({ f, i }) => (
              <div key={i} className={"vitem" + (vuln === i ? " cur" : "")} onClick={() => open(i)} title={f.message}>
                <span className={"sev " + f.severity}>{t(`vulns.severity.${f.severity}`)}</span>
                <span className="cw">{f.cwe}</span>
                <span className="cf">{f.confidence.toFixed(2)}</span>
                <span className="vm">{f.message}</span>
                <span className="vw a">{where(f)}</span>
              </div>
            ))}
          </div>
          {sel && (
            <div className="vdetail">
              <div className="vt">
                <span className={"sev " + sel.severity}>{t(`vulns.severity.${sel.severity}`)}</span> {sel.cwe} ·{" "}
                {t("vulns.confidence")} {sel.confidence.toFixed(2)}
              </div>
              <div className="vmsg">{sel.message}</div>
              <dl>
                <dt>{t("vulns.rule")}</dt>
                <dd>{rule ? `${rule.name} (${sel.rule})` : sel.rule}</dd>
                <dt>{t("vulns.where")}</dt>
                <dd>
                  <span className="tok addr" onClick={() => show(sel)}>
                    {where(sel)}
                  </span>
                </dd>
                {sel.provenance !== "binary" && (
                  <>
                    <dt>{t("vulns.provenance.label")}</dt>
                    <dd>{t(`vulns.provenance.${sel.provenance}`)}</dd>
                  </>
                )}
                {sel.evidence.insn && (
                  <>
                    <dt>{t("vulns.instruction")}</dt>
                    <dd className="mono">{sel.evidence.insn}</dd>
                  </>
                )}
                {sel.evidence.ir && (
                  <>
                    <dt>{t("vulns.ir")}</dt>
                    <dd className="mono">{sel.evidence.ir}</dd>
                  </>
                )}
                {sel.evidence.note && (
                  <>
                    <dt>{t("vulns.note")}</dt>
                    <dd>{sel.evidence.note}</dd>
                  </>
                )}
              </dl>
              {sel.evidence.path.length > 0 && (
                <div className="vpath">
                  <div className="vt">{t("vulns.path")}</div>
                  {sel.evidence.path.map((s, k) => (
                    <div key={k} className={"vstep" + (s.addr ? " go" : "")} onClick={() => s.addr && void go(s.addr)}>
                      <span className="n">{k + 1}</span>
                      <span className={"sk " + s.kind}>{t(`vulns.step.${s.kind}`)}</span>
                      <span className="vn">{s.note}</span>
                      {s.addr && <span className="a">{s.addr}</span>}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </>
      )}
    </>
  );
}
