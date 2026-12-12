import { Fragment } from "react";
import { targetName } from "../insn";
import { useStore } from "../store";
import type { Insn } from "../types";
import { big, hex } from "../util";

const TOKEN = /(#?-?0x[0-9a-f]+|\b\d+\b)/gi;

/** Operand string with numbers highlighted and addresses clickable. */
export function Operands({ ins }: { ins: Insn }) {
  const { info, func, go } = useStore();
  const mapped = (n: bigint) => info?.sections.some(s => n >= big(s.addr) && n < big(s.addr) + BigInt(s.size)) ?? false;
  const parts = ins.o.split(TOKEN);
  return (
    <>
      {parts.map((p, i) => {
        if (i % 2 === 0) return <Fragment key={i}>{p}</Fragment>;
        const raw = p.replace(/^#/, "");
        if (/^0x/i.test(raw)) {
          const n = BigInt(raw);
          if (ins.t && n === big(ins.t)) {
            const name = targetName(ins, func) ?? p;
            return (
              <span
                key={i}
                className="tok name"
                onClick={e => {
                  e.stopPropagation();
                  go(ins.t!);
                }}
              >
                {name}
              </span>
            );
          }
          if (n >= 0x1000n && mapped(n))
            return (
              <span
                key={i}
                className="tok addr"
                onClick={e => {
                  e.stopPropagation();
                  go(hex(n));
                }}
              >
                {p}
              </span>
            );
        }
        return (
          <span key={i} className="num">
            {p}
          </span>
        );
      })}
    </>
  );
}
