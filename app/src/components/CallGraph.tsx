import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import { edgeKey, edgePath, layoutGraph } from "../graph/layout";
import { usePanZoom } from "../graph/usePanZoom";
import { useStore } from "../store";
import type { CallGraph as CG } from "../types";

export function CallGraph() {
  const { t } = useTranslation();
  const { func, go, rev } = useStore();
  const [cg, setCg] = useState<CG | null>(null);
  useEffect(() => {
    if (func)
      api
        .callgraph(func.addr)
        .then(setCg)
        .catch(() => setCg(null));
  }, [func?.addr, rev]); // eslint-disable-line react-hooks/exhaustive-deps

  const g = useMemo(() => {
    if (!cg) return null;
    const nodes = cg.nodes.map(n => ({ id: n.addr, name: n.name, w: n.name.length * 7.3 + 26, h: 26 }));
    return { nodes, layout: layoutGraph(nodes, cg.edges, cg.root, 24, 60) };
  }, [cg]);

  const pz = usePanZoom(() => {
    const w = document.querySelector(".graphwrap")?.clientWidth ?? 1000;
    const root = g?.nodes.find(n => n.id === cg?.root);
    return { k: 1, y: 30, x: w / 2 - (g?.layout.x.get(cg?.root ?? "") ?? 0) - (root?.w ?? 0) / 2 };
  }, cg?.root);

  if (!cg || !g) return <div className="empty">{t("common.noFunction")}</div>;
  const { x: X, y: Y, back } = g.layout;
  const byId = new Map(g.nodes.map(n => [n.id, n]));
  return (
    <div className="graphwrap" ref={pz.ref} onMouseDown={pz.onMouseDown}>
      <div className="gcanvas" style={{ transform: pz.transform }}>
        <svg className="gedges">
          <defs>
            <marker id="ar-c" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
              <path d="M0,0L10,5L0,10z" fill="#6b7385" />
            </marker>
          </defs>
          {cg.edges.map(([a, b]) => {
            const A = byId.get(a),
              B = byId.get(b);
            if (!A || !B) return null;
            const isBack = back.has(edgeKey(a, b)) || Y.get(b)! <= Y.get(a)!;
            return (
              <path
                key={a + b}
                d={edgePath(X.get(a)! + A.w / 2, Y.get(a)! + A.h, X.get(b)! + B.w / 2, Y.get(b)!, isBack)}
                fill="none"
                stroke="#6b7385"
                strokeWidth={1.3}
                markerEnd="url(#ar-c)"
              />
            );
          })}
        </svg>
        {g.nodes.map(n => (
          <div
            key={n.id}
            data-nodrag
            className={"cgnode" + (n.id === cg.root ? " root" : "")}
            style={{ left: X.get(n.id), top: Y.get(n.id) }}
            onClick={() => go(n.id)}
          >
            {n.name}
          </div>
        ))}
      </div>
    </div>
  );
}
