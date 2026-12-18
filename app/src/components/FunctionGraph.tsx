import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { edgeKey, edgePath, layoutGraph } from "../graph/layout";
import { usePanZoom } from "../graph/usePanZoom";
import { displayComment, observedText, operandText } from "../insn";
import { useStore } from "../store";
import type { Block } from "../types";
import { textWidth } from "../util";

const FONT = '11.5px ui-monospace, "SF Mono", Menlo, Consolas, "DejaVu Sans Mono", monospace';
const COLORS = { t: "var(--green)", f: "var(--red)", u: "var(--blue)", x: "var(--yellow)", o: "var(--ucm)" } as const;

export function FunctionGraph() {
  const { t } = useTranslation();
  const { func, cur, select, go } = useStore();

  const g = useMemo(() => {
    if (!func) return null;
    const nodes = func.blocks.map((b: Block) => {
      const head = (b.start === func.addr ? func.name : b.insns[0].lbl || "loc_" + b.start.slice(2)) + ":";
      const lines = b.insns.map(i => {
        const note = [displayComment(i, func), observedText(i, t)].filter(Boolean).join("  ");
        const c = i.c ? "  ; " + i.c : note ? "  ; " + note : "";
        return `${i.a.slice(2)}  ${i.m.padEnd(7)} ${operandText(i, func)}${c}`;
      });
      const w = Math.min(textWidth([head, ...lines], FONT) + 20, 900);
      return { id: b.start, b, head, lines, w, h: (lines.length + 1) * 15 + 14 };
    });
    const edges: [string, string][] = func.blocks.flatMap(b =>
      [...b.succs, ...b.handlers].map(s => [b.start, s] as [string, string]),
    );
    return { nodes, edges, layout: layoutGraph(nodes, edges, func.addr) };
  }, [func, t]);

  const pz = usePanZoom(() => {
    const el = document.querySelector(".graphwrap");
    const w = el?.clientWidth ?? 1000;
    const root = g?.nodes.find(n => n.id === func?.addr);
    return { k: 1, y: 20, x: w / 2 - (g?.layout.x.get(func?.addr ?? "") ?? 0) - (root?.w ?? 0) / 2 };
  }, func?.addr);

  if (!func || !g) return <div className="empty">{t("common.noFunction")}</div>;
  const { x: X, y: Y, back } = g.layout;
  const byId = new Map(g.nodes.map(n => [n.id, n]));

  return (
    <div className="graphwrap" ref={pz.ref} onMouseDown={pz.onMouseDown}>
      <div className="gcanvas" style={{ transform: pz.transform }}>
        <svg className="gedges">
          <defs>
            {Object.entries(COLORS).map(([k, c]) => (
              <marker
                key={k}
                id={"ar-" + k}
                viewBox="0 0 10 10"
                refX="9"
                refY="5"
                markerWidth="7"
                markerHeight="7"
                orient="auto"
              >
                <path d="M0,0L10,5L0,10z" fill={c} />
              </marker>
            ))}
          </defs>
          {func.blocks.flatMap(b => {
            const a = byId.get(b.start)!;
            const seen = b.observed.map(s => {
              const dst = byId.get(s);
              if (!dst) return null;
              const x1 = X.get(a.id)! + a.w / 2,
                y1 = Y.get(a.id)! + a.h;
              const x2 = X.get(dst.id)! + dst.w / 2,
                y2 = Y.get(dst.id)!;
              return (
                <path
                  key={"o" + a.id + s}
                  d={edgePath(x1, y1, x2, y2, y2 <= y1)}
                  fill="none"
                  stroke={COLORS.o}
                  strokeWidth={1.5}
                  strokeDasharray="2 4"
                  markerEnd="url(#ar-o)"
                />
              );
            });
            return [
              ...seen,
              ...[...b.succs, ...b.handlers].map((s, idx) => {
                const dst = byId.get(s);
                const caught = idx >= b.succs.length;
                if (!dst) return null;
                const cond = !caught && b.succs.length === 2;
                const kind = caught ? "x" : cond ? (idx === 0 ? "t" : "f") : "u";
                const x1 = X.get(a.id)! + a.w / 2 + (cond ? (idx === 0 ? -10 : 10) : 0),
                  y1 = Y.get(a.id)! + a.h;
                const x2 = X.get(dst.id)! + dst.w / 2,
                  y2 = Y.get(dst.id)!;
                const isBack = back.has(edgeKey(a.id, dst.id)) || y2 <= y1;
                return (
                  <path
                    key={a.id + s + idx}
                    d={edgePath(x1, y1, x2, y2, isBack)}
                    fill="none"
                    stroke={COLORS[kind]}
                    strokeWidth={1.5}
                    strokeDasharray={caught ? "5 4" : undefined}
                    markerEnd={`url(#ar-${kind})`}
                  />
                );
              }),
            ];
          })}
        </svg>
        {g.nodes.map(n => (
          <div
            key={n.id}
            className={"gnode" + (n.id === func.addr ? " entry" : "")}
            style={{ left: X.get(n.id), top: Y.get(n.id), width: n.w }}
          >
            <div className="gh">{n.head}</div>
            {n.lines.map((l, i) => {
              const ins = n.b.insns[i];
              return (
                <div
                  key={ins.a}
                  data-nodrag
                  className={"gl" + (cur === ins.a ? " sel" : "")}
                  onClick={() => select(ins.a)}
                  onDoubleClick={() => ins.t && go(ins.t)}
                >
                  {l}
                </div>
              );
            })}
          </div>
        ))}
      </div>
    </div>
  );
}
