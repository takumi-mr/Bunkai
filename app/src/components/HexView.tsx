import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import { useStore } from "../store";
import type { HexDump } from "../types";
import { big, hex } from "../util";

export function HexView() {
  const { t } = useTranslation();
  const { info, cur, select } = useStore();
  const [dump, setDump] = useState<HexDump | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const selRef = useRef<HTMLSpanElement>(null);

  const load = (at: bigint) => {
    if (!info) return;
    const sec = info.sections.find(s => at >= big(s.addr) && at < big(s.addr) + BigInt(s.size));
    let start = at - (at % 16n) - 256n;
    if (sec && start < big(sec.addr)) start = big(sec.addr);
    if (start < 0n) start = 0n;
    api
      .hex(hex(start))
      .then(d => {
        setDump(d);
        setErr(null);
      })
      .catch(e => setErr(e.message));
  };

  useEffect(() => {
    if (info) load(big(cur ?? info.sections[0]?.addr ?? "0x0"));
  }, [cur, info]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    selRef.current?.scrollIntoView({ block: "center" });
  }, [dump]);

  if (err) return <div className="empty">{err}</div>;
  if (!dump) return null;
  const base = big(dump.addr);
  const bytes = dump.bytes.match(/../g) ?? [];
  const rows = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const a = base + BigInt(i);
    const chunk = bytes.slice(i, i + 16);
    rows.push(
      <div className="hx" key={i}>
        <span className="ad">{a.toString(16).padStart(12, "0")}</span>
        <span className="bs">
          {chunk.map((b, j) => {
            const addr = hex(a + BigInt(j));
            const sel = addr === cur;
            return (
              <span
                key={j}
                ref={sel ? selRef : undefined}
                className={"b" + (b === "00" ? " z" : "") + (sel ? " sel" : "")}
                onClick={() => select(addr)}
              >
                {b}
              </span>
            );
          })}
        </span>
        <span className="as">
          {chunk
            .map(b => {
              const c = parseInt(b, 16);
              return c >= 32 && c < 127 ? String.fromCharCode(c) : ".";
            })
            .join("")}
        </span>
      </div>,
    );
  }
  return (
    <div className="view hexview">
      <div className="dim">{t("hex.section", { name: dump.section, start: dump.sec_start, end: dump.sec_end })}</div>
      {rows}
      <div className="hxnav">
        <button onClick={() => load(base - 1024n > 0n ? base - 1024n + 256n : 0n)}>{t("hex.prev")}</button>{" "}
        <button onClick={() => load(base + BigInt(bytes.length) + 256n)}>{t("hex.next")}</button>
      </div>
    </div>
  );
}
