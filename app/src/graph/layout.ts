// Layered graph layout (Sugiyama-lite): back-edge removal, longest-path
// layering, barycenter ordering, parent-centred x placement.

export interface LNode {
  id: string;
  w: number;
  h: number;
}
export interface Layout {
  x: Map<string, number>;
  y: Map<string, number>;
  back: Set<string>;
  width: number;
  height: number;
}

export const edgeKey = (a: string, b: string) => a + ">" + b;

export function layoutGraph(nodes: LNode[], edges: [string, string][], root: string, gapX = 40, gapY = 50): Layout {
  const byId = new Map(nodes.map(n => [n.id, n]));
  const out = new Map(nodes.map(n => [n.id, [] as string[]]));
  const inn = new Map(nodes.map(n => [n.id, [] as string[]]));
  for (const [a, b] of edges)
    if (byId.has(a) && byId.has(b)) {
      out.get(a)!.push(b);
      inn.get(b)!.push(a);
    }

  // iterative DFS: find back edges, produce reverse post-order
  const state = new Map<string, number>(),
    back = new Set<string>(),
    post: string[] = [];
  for (const r of [root, ...nodes.map(n => n.id)]) {
    if (state.has(r) || !byId.has(r)) continue;
    const stack: [string, number][] = [[r, 0]];
    state.set(r, 1);
    while (stack.length) {
      const top = stack[stack.length - 1];
      const succ = out.get(top[0])!;
      if (top[1] < succ.length) {
        const s = succ[top[1]++];
        if (state.get(s) === 1) back.add(edgeKey(top[0], s));
        else if (!state.has(s)) {
          state.set(s, 1);
          stack.push([s, 0]);
        }
      } else {
        state.set(top[0], 2);
        post.push(top[0]);
        stack.pop();
      }
    }
  }
  const order = post.reverse();

  const layer = new Map<string, number>();
  for (const n of order) {
    let l = 0;
    for (const p of inn.get(n)!) if (!back.has(edgeKey(p, n)) && layer.has(p)) l = Math.max(l, layer.get(p)! + 1);
    layer.set(n, l);
  }
  const layers: string[][] = [];
  for (const n of order) (layers[layer.get(n)!] ??= []).push(n);

  const pos = new Map<string, number>();
  layers.forEach(L => L.forEach((n, i) => pos.set(n, i)));
  for (let it = 0; it < 4; it++) {
    for (let li = 1; li < layers.length; li++) {
      const bc = (n: string) => {
        const ps = inn.get(n)!.filter(p => layer.get(p)! < li);
        return ps.length ? ps.reduce((s, p) => s + pos.get(p)!, 0) / ps.length : pos.get(n)!;
      };
      layers[li].sort((a, b) => bc(a) - bc(b)).forEach((n, i) => pos.set(n, i));
    }
  }

  const X = new Map<string, number>(),
    Y = new Map<string, number>();
  let y = 0,
    minX = 0,
    maxX = 0;
  for (const L of layers) {
    const h = Math.max(...L.map(n => byId.get(n)!.h));
    const total = L.reduce((s, n) => s + byId.get(n)!.w, 0) + gapX * (L.length - 1);
    let cx = -total / 2;
    for (const n of L) {
      const ps = inn.get(n)!.filter(p => X.has(p) && !back.has(edgeKey(p, n)));
      const want = ps.length
        ? ps.reduce((s, p) => s + X.get(p)! + byId.get(p)!.w / 2, 0) / ps.length - byId.get(n)!.w / 2
        : cx;
      const x = Math.max(want, cx);
      X.set(n, x);
      Y.set(n, y);
      cx = x + byId.get(n)!.w + gapX;
      minX = Math.min(minX, x);
      maxX = Math.max(maxX, x + byId.get(n)!.w);
    }
    y += h + gapY + Math.min(L.length, 6) * 4;
  }
  return { x: X, y: Y, back, width: maxX - minX, height: y };
}

export function edgePath(x1: number, y1: number, x2: number, y2: number, isBack: boolean): string {
  if (isBack) {
    const off = Math.max(x1, x2) + 30;
    return `M${x1},${y1} C${x1},${y1 + 30} ${off},${y1 + 30} ${off},${(y1 + y2) / 2} S${x2},${y2 - 40} ${x2},${y2}`;
  }
  const dy = Math.max(20, (y2 - y1) / 2);
  return `M${x1},${y1} C${x1},${y1 + dy} ${x2},${y2 - dy} ${x2},${y2}`;
}
