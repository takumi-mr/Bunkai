import { useVirtualizer } from "@tanstack/react-virtual";
import { useEffect, useMemo, useRef } from "react";
import { useTranslation } from "react-i18next";
import { useStore } from "../store";
import type { VulnFinding } from "../types";
import { bySeverity } from "../util";

const LINE = 18;

/** One file of the open source tree, read-only, with the lines that have findings marked. */
export function SourceView() {
  const { t } = useTranslation();
  const { sources, source, vulns, vuln, selectVuln, setLTab } = useStore();
  const scroller = useRef<HTMLDivElement>(null);
  const lines = useMemo(() => source?.text.split(/\r\n|\r|\n/) ?? [], [source]);

  // the findings that start on each line, the most severe first
  const marks = useMemo(() => {
    const m = new Map<number, { f: VulnFinding; i: number }[]>();
    for (const [i, f] of (vulns?.findings ?? []).entries()) {
      const s = f.location.span;
      if (!s || s.file !== source?.path) continue;
      m.set(s.line, [...(m.get(s.line) ?? []), { f, i }]);
    }
    for (const list of m.values()) list.sort((a, b) => bySeverity(a.f, b.f));
    return m;
  }, [vulns, source]);

  const selected = vuln !== null ? vulns?.findings[vuln]?.location.span : undefined;
  const inSelected = (line: number) =>
    selected?.file === source?.path && !!selected && line >= selected.line && line <= selected.end_line;

  const v = useVirtualizer({
    count: lines.length,
    getScrollElement: () => scroller.current,
    estimateSize: () => LINE,
    overscan: 30,
  });
  // show the line that was asked for; `source` is a new object for every request
  useEffect(() => {
    if (source?.line) v.scrollToIndex(source.line - 1, { align: "center" });
    else scroller.current?.scrollTo(0, 0);
  }, [source]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!source) return <div className="empty">{t("sources.pick", { path: sources?.path })}</div>;
  return (
    <>
      <div className="tabs">
        <div className="tab on">{source.path}</div>
      </div>
      <div className="list source" ref={scroller}>
        <div style={{ height: v.getTotalSize(), position: "relative" }}>
          {v.getVirtualItems().map(it => {
            const line = it.index + 1;
            const here = marks.get(line);
            return (
              <div
                key={it.key}
                className={"sl" + (inSelected(line) ? " sel" : "")}
                style={{ transform: `translateY(${it.start}px)`, height: LINE }}
              >
                <span
                  className={"mk" + (here ? " " + here[0].f.severity : "")}
                  title={here?.map(({ f }) => `${f.cwe} ${f.message}`).join("\n")}
                  onClick={() => {
                    if (!here) return;
                    selectVuln(here[0].i);
                    setLTab("vulns");
                  }}
                >
                  {here && "●"}
                </span>
                <span className="ln">{line}</span>
                <span>{lines[it.index]}</span>
              </div>
            );
          })}
        </div>
      </div>
    </>
  );
}
