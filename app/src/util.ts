import type { VulnFinding, VulnSeverity } from "./types";

export const big = (h: string) => BigInt(h);
export const hex = (n: bigint | number | string) => "0x" + BigInt(n).toString(16);
export const pad = (h: string, n = 12) => h.slice(2).padStart(n, "0");

let ctx: CanvasRenderingContext2D | null = null;
export function textWidth(lines: string[], font: string): number {
  ctx ??= document.createElement("canvas").getContext("2d");
  if (!ctx) return Math.max(...lines.map(l => l.length)) * 7;
  ctx.font = font;
  return Math.max(...lines.map(l => ctx!.measureText(l).width));
}

const RANK: Record<VulnSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

/** the order of findings: by severity, then by confidence */
export const bySeverity = (a: VulnFinding, b: VulnFinding) =>
  RANK[a.severity] - RANK[b.severity] || b.confidence - a.confidence;
