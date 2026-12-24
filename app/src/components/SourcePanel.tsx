import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useStore, type LeftTab } from "../store";
import { VulnPanel } from "./VulnPanel";

const TABS: LeftTab[] = ["files", "vulns"];

/** The left side while a source tree is open: its files, and what the scan found in them. */
export function SourcePanel() {
  const { t } = useTranslation();
  const { ltab, setLTab, sources, source, openSource, vulns } = useStore();
  const [filter, setFilter] = useState("");
  const q = filter.toLowerCase();
  const files = (sources?.files ?? []).filter(f => f.path.toLowerCase().includes(q));

  // the number of findings of each file
  const found = new Map<string, number>();
  for (const f of vulns?.findings ?? []) {
    const file = f.location.span?.file;
    if (file) found.set(file, (found.get(file) ?? 0) + 1);
  }

  return (
    <section className="panel">
      <div className="tabs">
        {TABS.map(tab => (
          <div key={tab} className={"tab" + (tab === ltab ? " on" : "")} onClick={() => setLTab(tab)}>
            {t(`tabs.${tab}`)}
          </div>
        ))}
      </div>
      {ltab === "vulns" ? (
        <VulnPanel />
      ) : (
        <>
          <input
            className="filter"
            placeholder={t("sources.filter")}
            value={filter}
            onChange={e => setFilter(e.target.value)}
          />
          <div className="list">
            {files.map(f => (
              <div
                key={f.path}
                className={"srow" + (source?.path === f.path ? " cur" : "")}
                title={t("sources.lines", { path: f.path, count: f.lines })}
                onClick={() => openSource(f.path)}
              >
                <span className={f.kind === "manifest" ? "d" : "n"}>{f.path}</span>
                {found.has(f.path) && <span className="fc">{found.get(f.path)}</span>}
              </div>
            ))}
          </div>
        </>
      )}
    </section>
  );
}
