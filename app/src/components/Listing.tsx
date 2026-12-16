import { useVirtualizer } from "@tanstack/react-virtual";
import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { displayComment, observedText } from "../insn";
import { useEmu } from "../emu/store";
import { useStore } from "../store";
import type { Insn } from "../types";
import { big, hex, pad } from "../util";
import type { VulnSeverity } from "../types";
import { Operands } from "./Operands";

type Row =
  | { kind: "header" }
  | { kind: "label"; addr: string; text: string; xrefs: number }
  | { kind: "insn"; ins: Insn }
  | { kind: "gap" };

export function Listing() {
  const { t } = useTranslation();
  const { func, cur, select, go } = useStore();
  // JVM mnemonics (`invokeinterface`) need a wider column
  const jvm = useStore(s => s.info?.arch === "jvm");
  const scroller = useRef<HTMLDivElement>(null);
  // the emulator marks the instruction it is about to run, and keeps the breakpoints
  const emuOpen = useEmu(s => s.open);
  const emuPc = useEmu(s => (s.open && s.status !== "error" && s.status !== "loading" ? hex(s.pc) : null));
  const breakpoints = useEmu(s => s.breakpoints);
  // the places that the last vulnerability scan reported: address -> the worst severity and the text
  const vulns = useStore(s => s.vulns);
  const marks = useMemo(() => {
    const order: VulnSeverity[] = ["low", "medium", "high", "critical"];
    const m = new Map<string, { sev: VulnSeverity; text: string }>();
    for (const f of vulns?.findings ?? []) {
      if (!f.location.addr) continue;
      const a = hex(f.location.addr);
      const text = t("vulns.marker", { rule: f.rule, cwe: f.cwe, message: f.message });
      const old = m.get(a);
      if (!old) m.set(a, { sev: f.severity, text });
      else
        m.set(a, {
          sev: order.indexOf(f.severity) > order.indexOf(old.sev) ? f.severity : old.sev,
          text: old.text + "\n" + text,
        });
    }
    return m;
  }, [vulns, t]);
  const toggleBreakpoint = useEmu(s => s.toggleBreakpoint);
  const emuReady = useEmu(s => s.status === "ready");
  const runTo = useEmu(s => s.runTo);
  const setPc = useEmu(s => s.setPc);
  // the right-click menu of an instruction while the emulator is open
  const [menu, setMenu] = useState<{ x: number; y: number; addr: string } | null>(null);
  useEffect(() => {
    if (!menu) return;
    const close = () => setMenu(null);
    window.addEventListener("click", close);
    window.addEventListener("blur", close);
    return () => {
      window.removeEventListener("click", close);
      window.removeEventListener("blur", close);
    };
  }, [menu]);

  const rows = useMemo((): Row[] => {
    if (!func) return [];
    const out: Row[] = [{ kind: "header" }];
    const blocks = [...func.blocks].sort((a, b) => (big(a.start) < big(b.start) ? -1 : 1));
    for (const b of blocks) {
      if (b.start !== func.addr) {
        out.push({ kind: "gap" });
        out.push({
          kind: "label",
          addr: b.start,
          text: b.insns[0].lbl || "loc_" + b.start.slice(2),
          xrefs: b.insns[0].x,
        });
      }
      for (const ins of b.insns) out.push({ kind: "insn", ins });
    }
    return out;
  }, [func]);

  const v = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scroller.current,
    estimateSize: i =>
      rows[i].kind === "header" ? (func?.comment ? 4 : 3) * 18 + 10 : rows[i].kind === "gap" ? 6 : 18,
    overscan: 30,
  });

  // keep the current address visible (on navigation)
  useEffect(() => {
    const i = rows.findIndex(r => (r.kind === "insn" && r.ins.a === cur) || (r.kind === "label" && r.addr === cur));
    if (i >= 0) v.scrollToIndex(i, { align: "auto" });
  }, [cur, rows]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!func) return <div className="empty">{t("common.openToStart")}</div>;

  return (
    <div className={"view listing" + (jvm ? " jvm" : "")} ref={scroller}>
      <div style={{ height: v.getTotalSize(), position: "relative" }}>
        {v.getVirtualItems().map(it => {
          const r = rows[it.index];
          const style = { transform: `translateY(${it.start}px)`, height: it.size };
          if (r.kind === "gap") return <div key={it.key} className="lrow" style={style} />;
          if (r.kind === "header")
            return (
              <div
                key={it.key}
                className={"lrow fhdr" + (cur === func.addr ? " sel" : "")}
                style={style}
                onClick={() => select(func.addr)}
              >
                <div>; ================ FUNCTION ================</div>
                <div>
                  ;{" "}
                  <span className={"fn" + (func.prov ? " prov" : "")}>
                    {func.name}
                    {func.prov ? "?" : ""}
                  </span>{" "}
                  @ {func.addr} size={func.size} blocks={func.blocks.length}
                  {func.thunk ? `   thunk → ${func.thunk}` : ""}
                </div>
                {func.comment ? <div className="uc">; {func.comment}</div> : null}
                <div>
                  ; {t("listing.callers")}{" "}
                  {func.callers.length === 0
                    ? "—"
                    : func.callers.slice(0, 8).map((c, i) => (
                        <span key={c.addr}>
                          {i ? ", " : ""}
                          <span
                            className="tok name"
                            onClick={e => {
                              e.stopPropagation();
                              go(c.addr);
                            }}
                          >
                            {c.name ?? c.addr}
                          </span>
                        </span>
                      ))}
                  {func.callers.length > 8 ? " …" : ""}
                </div>
              </div>
            );
          if (r.kind === "label")
            return (
              <div
                key={it.key}
                className={"lrow lbl" + (cur === r.addr ? " sel" : "")}
                style={style}
                onClick={() => select(r.addr)}
              >
                {r.text}:{r.xrefs ? <span className="xc">[XREF {r.xrefs}]</span> : null}
              </div>
            );
          const ins = r.ins;
          const ac = [displayComment(ins, func), observedText(ins, t)].filter(Boolean).join("  ");
          const isPc = emuPc === ins.a;
          const isBp = breakpoints.includes(ins.a);
          const mark = marks.get(ins.a);
          return (
            <div
              key={it.key}
              className={
                "lrow" + (cur === ins.a ? " sel" : "") + (isPc ? " pc" : "") + (mark ? " vuln " + mark.sev : "")
              }
              style={style}
              title={mark?.text}
              onClick={() => select(ins.a)}
              onDoubleClick={() => ins.t && go(ins.t)}
              onContextMenu={e => {
                if (!emuOpen) return;
                e.preventDefault();
                select(ins.a);
                setMenu({ x: e.clientX, y: e.clientY, addr: ins.a });
              }}
            >
              {emuOpen && (
                <span
                  className={"gt" + (isBp ? " bp" : "")}
                  title={t("emu.breakpointTitle")}
                  onClick={e => {
                    e.stopPropagation();
                    toggleBreakpoint(ins.a);
                  }}
                >
                  {isPc ? "▶" : isBp ? "●" : ""}
                </span>
              )}
              <span className="ad">{pad(ins.a)}</span>
              <span className="by">{ins.b.slice(0, 20)}</span>
              <span className="mn">{ins.m}</span>
              <span className="op">
                <Operands ins={ins} />
              </span>
              {ins.c ? <span className="uc">; {ins.c}</span> : null}
              {ac ? <span className="cm">; {ac}</span> : null}
            </div>
          );
        })}
      </div>
      {menu && (
        <div className="ctx" style={{ left: menu.x, top: menu.y }}>
          <button disabled={!emuReady} onClick={() => runTo(menu.addr)}>
            {t("emu.runToHere")}
          </button>
          <button disabled={!emuReady} onClick={() => setPc(menu.addr)}>
            {t("emu.setPcHere")}
          </button>
          <button onClick={() => toggleBreakpoint(menu.addr)}>{t("emu.breakpointTitle")}</button>
        </div>
      )}
    </div>
  );
}
