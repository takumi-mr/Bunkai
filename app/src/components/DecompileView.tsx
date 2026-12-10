import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api";
import { useStore } from "../store";
import type { Decompiled } from "../types";

const KEYWORDS = new Set(["if", "else", "while", "do", "for", "switch", "case", "default", "break", "continue", "return", "goto", "sizeof"]);
const TYPES = new Set(["void", "char", "bool", "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "__int128", "unsigned"]);
const TOKEN = /(\/\*.*?\*\/)|("(?:[^"\\]|\\.)*")|(\b0x[0-9a-fA-F]+\b|\b\d+\b)|([A-Za-z_]\w*)/g;

/** One line of pseudo-C as coloured spans; identifiers that are functions of the binary are links. */
function Line({ text, links, go }: { text: string; links: Record<string, string>; go: (a: string) => void }) {
  const out: React.ReactNode[] = [];
  let last = 0;
  let k = 0;
  for (const m of text.matchAll(TOKEN)) {
    const i = m.index ?? 0;
    if (i > last) out.push(text.slice(last, i));
    const [tok, cmt, str, num, id] = m;
    if (cmt) out.push(<span key={k++} className="c-cmt">{tok}</span>);
    else if (str) out.push(<span key={k++} className="c-str">{tok}</span>);
    else if (num) out.push(<span key={k++} className="num">{tok}</span>);
    else if (id && KEYWORDS.has(id)) out.push(<span key={k++} className="c-kw">{tok}</span>);
    else if (id && TYPES.has(id)) out.push(<span key={k++} className="c-ty">{tok}</span>);
    else if (id && links[id]) out.push(<span key={k++} className="tok name" onClick={() => go(links[id])}>{tok}</span>);
    else if (id && /^(loc_|bb_)/.test(id)) out.push(<span key={k++} className="c-lbl">{tok}</span>);
    else out.push(tok);
    last = i + tok.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return <>{out}</>;
}

export function DecompileView() {
  const { func, rev, go, showToast } = useStore();
  const [d, setD] = useState<Decompiled | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const seq = useRef(0);

  useEffect(() => {
    if (!func) return;
    setD(null);
    setErr(null);
    if (func.thunk) {
      setErr(`thunk → ${func.thunk}: nothing to decompile`);
      return;
    }
    const n = ++seq.current;
    setBusy(true);
    api.decompile(func.addr)
      .then(r => { if (n === seq.current) setD(r); })
      .catch(e => { if (n === seq.current) setErr((e as Error).message); })
      .finally(() => { if (n === seq.current) setBusy(false); });
  }, [func?.addr, rev]); // eslint-disable-line react-hooks/exhaustive-deps

  const lines = useMemo(() => (d ? d.c.replace(/\n+$/, "").split("\n") : []), [d]);

  if (!func) return <div className="empty">Open a binary to start.</div>;
  return (
    <div className="view decomp">
      <div className="dbar">
        <span>{func.name} @ {func.addr}</span>
        {d && <span className={d.gotos ? "warn" : "dim"}>{d.gotos ? `${d.gotos} goto` : "structured"}</span>}
        {busy && <span className="dim">decompiling…</span>}
        <span className="grow" />
        {d && <button onClick={() => navigator.clipboard.writeText(d.c).then(() => showToast("copied"))}>Copy</button>}
      </div>
      {err && <div className="empty">{err}</div>}
      {d && (
        <pre className="code">
          {lines.map((l, i) => (
            <div key={i} className="cl"><span className="ln">{i + 1}</span><span><Line text={l} links={d.links} go={a => go(a)} /></span></div>
          ))}
        </pre>
      )}
    </div>
  );
}
