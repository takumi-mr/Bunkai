import type { TFunction } from "i18next";
import type { Func, Insn } from "./types";

/** Name shown for a branch/call target: symbol, user label, or loc_xxx inside the function. */
export function targetName(ins: Insn, f: Func | null): string | null {
  if (!ins.t) return null;
  if (ins.tn) return ins.tp ? ins.tn + "?" : ins.tn;
  const blk = f?.blocks.find(b => b.start === ins.t);
  if (blk) return blk.insns[0].lbl || "loc_" + ins.t.slice(2);
  return null;
}

/** Auto comment without the part that only repeats the target name already shown in the operand. */
export function displayComment(ins: Insn, f: Func | null): string {
  let ac = ins.ac || "";
  const tn = targetName(ins, f);
  if (tn && ac.startsWith(tn.replace(/\?$/, ""))) ac = ac.slice(tn.replace(/\?$/, "").length).replace(/^,\s*/, "");
  if (ins.vn) ac = ac ? `${ac}  ${ins.vn}` : ins.vn;
  return ac;
}

/** Operand text with the branch target replaced by its name (for plain-text views). */
export function operandText(ins: Insn, f: Func | null): string {
  const tn = targetName(ins, f);
  if (!ins.t || !tn) return ins.o;
  return ins.o.replace(new RegExp("#?" + ins.t, "i"), tn);
}

/** Where this indirect jump or call went in runs of the emulator (a hint, not a proof). */
export function observedText(ins: Insn, t: TFunction): string {
  if (!ins.ob.length) return "";
  return t("insn.observed", { targets: ins.ob.map(n => n.name ?? n.addr).join(", ") });
}

export function findInsn(f: Func | null, addr: string | null): Insn | null {
  if (!f || !addr) return null;
  for (const b of f.blocks) for (const i of b.insns) if (i.a === addr) return i;
  return null;
}
