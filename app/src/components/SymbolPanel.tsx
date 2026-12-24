import { useVirtualizer } from "@tanstack/react-virtual";
import { useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useStore, type LeftTab } from "../store";
import { big } from "../util";
import { ProtectionsPanel } from "./ProtectionsPanel";
import { VulnPanel } from "./VulnPanel";

interface Col {
  label: string;
  cls: string;
  key?: string;
}
interface Row {
  key: string;
  go: string;
  cells: string[];
  title?: string;
  current?: boolean;
  onString?: boolean;
  prov?: boolean;
}

const TABS: LeftTab[] = ["functions", "imports", "exports", "strings", "sections", "vulns", "protections"];

export function SymbolPanel() {
  const { t, i18n } = useTranslation();
  const { ltab, setLTab, info, funcs, syms, strings, func, go, select, setCTab } = useStore();
  const [filter, setFilter] = useState("");
  const [sort, setSort] = useState<{ key: string; dir: number }>({ key: "addr", dir: 1 });
  const scroller = useRef<HTMLDivElement>(null);

  const { cols, rows } = useMemo((): { cols: Col[]; rows: Row[] } => {
    const q = filter.toLowerCase();
    const m = (...s: string[]) => !q || s.some(x => x.toLowerCase().includes(q));
    switch (ltab) {
      case "functions": {
        const list = funcs.map(f => ({ ...f, name: f.name ?? f.addr })).filter(f => m(f.name, f.addr));
        const k = sort.key as "addr" | "name" | "size" | "xrefs";
        list.sort((a, b) => {
          const x = k === "addr" ? big(a.addr) : a[k],
            y = k === "addr" ? big(b.addr) : b[k];
          return (x < y ? -1 : x > y ? 1 : 0) * sort.dir;
        });
        return {
          cols: [
            { label: t("symbols.name"), cls: "n", key: "name" },
            { label: t("symbols.address"), cls: "a", key: "addr" },
            { label: t("symbols.size"), cls: "d", key: "size" },
            { label: t("symbols.xrefs"), cls: "d", key: "xrefs" },
          ],
          rows: list.map(f => ({
            key: f.addr,
            go: f.addr,
            cells: [(f.thunk ? "⇢ " : "") + f.name + (f.prov ? "?" : ""), f.addr, String(f.size), String(f.xrefs)],
            title: f.prov
              ? t("symbols.suggestion", {
                  name: f.name,
                  confidence: f.prov.confidence.toFixed(2),
                  reason: f.prov.reason ?? "",
                })
              : f.name,
            current: func?.addr === f.addr,
            prov: !!f.prov,
          })),
        };
      }
      case "imports":
        return {
          cols: [
            { label: t("symbols.name"), cls: "n" },
            { label: t("symbols.library"), cls: "d" },
            { label: t("symbols.slot"), cls: "a" },
          ],
          rows: (syms?.imports ?? [])
            .filter(i => m(i.name, i.library))
            .map(i => ({
              key: i.slot + i.name,
              go: i.thunk ?? i.stub ?? i.slot,
              cells: [i.name, i.linked ? (i.linked.file.split(/[\\/]/).pop() ?? i.library) : i.library, i.slot],
              title: i.linked ? `${i.linked.file} ${i.linked.addr}` : i.name,
            })),
        };
      case "exports":
        return {
          cols: [
            { label: t("symbols.name"), cls: "n" },
            { label: t("symbols.address"), cls: "a" },
          ],
          rows: (syms?.exports ?? [])
            .filter(e => m(e.name, e.forwarder ?? ""))
            .map(e => ({
              key: e.addr + e.name,
              go: e.addr,
              cells: [e.forwarder ? `${e.name} → ${e.forwarder}` : e.name, e.addr],
            })),
        };
      case "strings":
        return {
          cols: [
            { label: t("symbols.string"), cls: "s" },
            { label: t("symbols.address"), cls: "a" },
            { label: t("symbols.xrefs"), cls: "d" },
            { label: t("symbols.encoding"), cls: "d" },
          ],
          rows: strings
            .filter(s => m(s.value))
            .map(s => ({
              key: s.addr,
              go: s.addr,
              cells: [s.value, s.addr, String(s.xrefs), s.enc],
              title: s.value,
              onString: true,
            })),
        };
      case "sections":
        return {
          cols: [
            { label: t("symbols.name"), cls: "n" },
            { label: t("symbols.address"), cls: "a" },
            { label: t("symbols.size"), cls: "d" },
            { label: t("symbols.permissions"), cls: "d" },
          ],
          rows: (info?.sections ?? [])
            .filter(s => m(s.name))
            .map(s => ({ key: s.addr + s.name, go: s.addr, cells: [s.name, s.addr, String(s.size), s.perm] })),
        };
      // these have panels of their own
      case "files":
      case "protections":
      case "vulns":
        return { cols: [], rows: [] };
    }
  }, [ltab, filter, sort, funcs, syms, strings, info, func, t]);

  const v = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scroller.current,
    estimateSize: () => 20,
    overscan: 20,
  });
  const grid =
    cols.length === 4
      ? "minmax(0,1fr) 13ch 7ch 4ch"
      : cols.length === 3
        ? "minmax(0,1fr) minmax(0,10ch) 13ch"
        : "minmax(0,1fr) 13ch";

  const open = (r: Row) => {
    if (r.onString) {
      select(r.go);
      setCTab("hex");
    } else go(r.go);
  };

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
      ) : ltab === "protections" ? (
        <ProtectionsPanel />
      ) : (
        <>
          <input
            className="filter"
            placeholder={t("symbols.filter", { total: rows.length.toLocaleString(i18n.language) })}
            value={filter}
            onChange={e => setFilter(e.target.value)}
          />
          <div className="vhead" style={{ gridTemplateColumns: grid }}>
            {cols.map(c => (
              <div
                key={c.label}
                onClick={() => c.key && setSort(s => ({ key: c.key!, dir: s.key === c.key ? -s.dir : 1 }))}
              >
                {c.label}
                {c.key && sort.key === c.key && ltab === "functions" ? (sort.dir > 0 ? " ▲" : " ▼") : ""}
              </div>
            ))}
          </div>
          <div className="list" ref={scroller}>
            <div style={{ height: v.getTotalSize(), position: "relative" }}>
              {v.getVirtualItems().map(it => {
                const r = rows[it.index];
                return (
                  <div
                    key={r.key}
                    className={"vrow" + (r.current ? " cur" : "")}
                    title={r.title}
                    style={{ transform: `translateY(${it.start}px)`, gridTemplateColumns: grid }}
                    onClick={() => open(r)}
                  >
                    {r.cells.map((c, i) => (
                      <div key={i} className={cols[i].cls + (i === 0 && r.prov ? " prov" : "")}>
                        {c}
                      </div>
                    ))}
                  </div>
                );
              })}
            </div>
          </div>
        </>
      )}
    </section>
  );
}
