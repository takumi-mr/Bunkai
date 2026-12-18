import { useCallback, useEffect, useRef, useState } from "react";

export interface View {
  x: number;
  y: number;
  k: number;
}

/** Drag to pan, wheel to zoom around the cursor. */
export function usePanZoom(initial: () => View, resetKey: unknown) {
  const ref = useRef<HTMLDivElement>(null);
  const [view, setView] = useState<View>({ x: 0, y: 0, k: 1 });
  const drag = useRef<{ x: number; y: number } | null>(null);
  const init = useRef(initial);
  useEffect(() => {
    init.current = initial;
  });

  useEffect(() => {
    setView(init.current());
  }, [resetKey]);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const r = el.getBoundingClientRect();
      const mx = e.clientX - r.left,
        my = e.clientY - r.top;
      setView(v => {
        const k = Math.min(3, Math.max(0.1, v.k * (e.deltaY < 0 ? 1.12 : 1 / 1.12)));
        return { k, x: mx - ((mx - v.x) * k) / v.k, y: my - ((my - v.y) * k) / v.k };
      });
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, []);

  const onMouseDown = useCallback((e: React.MouseEvent) => {
    if ((e.target as HTMLElement).closest("[data-nodrag]")) return;
    setView(v => {
      drag.current = { x: e.clientX - v.x, y: e.clientY - v.y };
      return v;
    });
    const move = (ev: MouseEvent) => {
      const d = drag.current;
      if (d) setView(v => ({ ...v, x: ev.clientX - d.x, y: ev.clientY - d.y }));
    };
    const up = () => {
      drag.current = null;
      window.removeEventListener("mousemove", move);
      window.removeEventListener("mouseup", up);
    };
    window.addEventListener("mousemove", move);
    window.addEventListener("mouseup", up);
  }, []);

  return { ref, view, onMouseDown, transform: `translate(${view.x}px,${view.y}px) scale(${view.k})` };
}
