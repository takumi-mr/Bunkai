import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import { layoutGraph } from "../graph/layout";
import { useStore } from "../store";
import type { PipelineNode, PipelineState } from "../types";

const W = 156;
const H = 54;
const GAP_ROW = 14;
const GAP_COL = 34;
const POLL_MS = 250;

/** 1234 → "1.2 s", 56 → "56 ms" */
export function duration(ms: number): string {
  return ms >= 1000 ? `${(ms / 1000).toFixed(ms >= 10000 ? 0 : 1)} s` : `${ms} ms`;
}

/** the state of the analysis pipeline, polled while `active` */
export function usePipeline(active: boolean): PipelineState | null {
  const [state, setState] = useState<PipelineState | null>(null);
  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      try {
        const s = await api.pipeline();
        if (alive) setState(s);
      } catch {
        // the server may be busy; the next poll tries again
      }
      if (alive && active) timer = setTimeout(tick, POLL_MS);
    };
    tick();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [active]);
  return state;
}

function Graph({ nodes }: { nodes: PipelineNode[] }) {
  const { t } = useTranslation();
  const g = useMemo(() => {
    // the layout runs top to bottom, so it is given the transposed boxes and the result is turned
    const ln = nodes.map(n => ({ id: n.id, w: H, h: W }));
    const edges = nodes.flatMap(n => n.requires.map(r => [r, n.id] as [string, string]));
    const root = nodes[0]?.id ?? "";
    const l = layoutGraph(ln, edges, root, GAP_ROW, GAP_COL);
    let min = Infinity;
    for (const n of nodes) min = Math.min(min, l.x.get(n.id) ?? 0);
    const pos = new Map(nodes.map(n => [n.id, { x: l.y.get(n.id) ?? 0, y: (l.x.get(n.id) ?? 0) - min }]));
    const width = Math.max(...[...pos.values()].map(p => p.x)) + W;
    const height = Math.max(...[...pos.values()].map(p => p.y)) + H;
    return { pos, width, height, edges };
  }, [nodes]);
  if (!nodes.length) return null;
  return (
    <div className="pl-scroll">
      <div className="pl-graph" style={{ width: g.width, height: g.height }}>
        <svg width={g.width} height={g.height}>
          {g.edges.map(([a, b]) => {
            const p = g.pos.get(a);
            const q = g.pos.get(b);
            if (!p || !q) return null;
            const x1 = p.x + W,
              y1 = p.y + H / 2,
              x2 = q.x,
              y2 = q.y + H / 2;
            const dx = Math.max(12, (x2 - x1) / 2);
            return (
              <path
                key={a + ">" + b}
                d={`M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`}
                className="pl-edge"
              />
            );
          })}
        </svg>
        {nodes.map(n => {
          const p = g.pos.get(n.id)!;
          const pct = n.progress && n.progress.total ? Math.min(100, (100 * n.progress.done) / n.progress.total) : null;
          return (
            <div
              key={n.id}
              className={"pl-node " + n.status}
              style={{ left: p.x, top: p.y, width: W, height: H }}
              title={n.detail ?? n.label}
            >
              <div className="pl-name">
                {n.status === "running" && <span className="spinner small" />}
                <span>{n.label}</span>
              </div>
              <div className="pl-meta">
                <span>{t(`pipeline.status.${n.status}`)}</span>
                {n.elapsed_ms != null && <span>{duration(n.elapsed_ms)}</span>}
              </div>
              {pct != null && <div className="pl-bar" style={{ width: pct + "%" }} />}
            </div>
          );
        })}
      </div>
    </div>
  );
}

/** the work that goes on after a file is open (the decompiler's preparation), in the footer */
export function PipelineBadge() {
  const { t } = useTranslation();
  const { busy, setPipelineOpen } = useStore();
  const [node, setNode] = useState<PipelineNode | null>(null);
  useEffect(() => {
    let alive = true;
    const tick = async () => {
      try {
        const s = await api.pipeline();
        const n = s.nodes.find(x => x.kind === "decompile" && x.status === "running") ?? null;
        if (alive) setNode(n);
      } catch {
        // no server yet; the next poll tries again
      }
    };
    tick();
    const id = setInterval(tick, 1000);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, [busy]);
  if (!node) return null;
  const pct = node.progress?.total ? Math.floor((100 * node.progress.done) / node.progress.total) : null;
  return (
    <span className="badge" title={t("pipeline.backgroundTitle")} onClick={() => setPipelineOpen(true)}>
      <span className="spinner small" /> {t("pipeline.background", { pct: pct ?? 0 })}
    </span>
  );
}

/** the pipeline of the open file: shown while something runs, or when asked for */
export function PipelineOverlay() {
  const { t } = useTranslation();
  const { busy, pipelineOpen, setPipelineOpen } = useStore();
  const shown = !!busy || pipelineOpen;
  const state = usePipeline(shown);
  const [asked, setAsked] = useState(false);
  useEffect(() => {
    if (!busy) setAsked(false);
  }, [busy]);
  if (!shown) return null;

  const running = !!state?.busy;
  const cancelling = asked || !!state?.cancelling;
  const total = state?.nodes.reduce((s, n) => s + (n.elapsed_ms ?? 0), 0) ?? 0;
  return (
    <div className="pipeline" role="dialog">
      <div className="pl-head">
        {running || busy ? <span className="spinner" /> : null}
        <b>{busy ?? state?.label ?? t("pipeline.title")}</b>
        <span className="sp" />
        {!running && state && <span className="dim">{t("pipeline.total", { time: duration(total) })}</span>}
        {busy ? (
          <button
            disabled={cancelling}
            title={t("pipeline.cancelTitle")}
            onClick={() => {
              setAsked(true);
              api.cancelPipeline().catch(() => setAsked(false));
            }}
          >
            {t(cancelling ? "pipeline.cancelling" : "pipeline.cancel")}
          </button>
        ) : (
          <>
            {state?.nodes.some(n => n.kind === "decompile" && n.status === "running") && (
              <button title={t("pipeline.stopBackgroundTitle")} onClick={() => api.cancelPipeline().catch(() => {})}>
                {t("pipeline.stopBackground")}
              </button>
            )}
            <button onClick={() => setPipelineOpen(false)}>{t("pipeline.close")}</button>
          </>
        )}
      </div>
      {state?.nodes.length ? <Graph nodes={state.nodes} /> : <div className="empty">{t("pipeline.none")}</div>}
      {cancelling && busy && <div className="hint">{t("pipeline.cancelHint")}</div>}
    </div>
  );
}
