import { useEffect, useState } from "react";
import { api } from "../api";
import { useStore } from "../store";
import type { Xrefs } from "../types";

export function Inspector() {
  const { info, func, cur, go, rev, refresh, showToast } = useStore();
  const resolve = async (addr: string, accept: boolean, slot?: string) => {
    try { await api.resolveSuggestion(addr, accept, slot); } catch (e) { showToast((e as Error).message); return; }
    await refresh();
  };
  const [xr, setXr] = useState<Xrefs | null>(null);
  useEffect(() => { if (cur) api.xrefs(cur).then(setXr).catch(() => setXr(null)); }, [cur, rev]);
  if (!info) return <section className="panel"><div className="tabs"><div className="tab on">Inspector</div></div></section>;
  return (
    <section className="panel">
      <div className="tabs"><div className="tab on">Inspector</div></div>
      <div className="side">
        {xr && (
          <>
            <h3>References to {xr.name ?? xr.addr} ({xr.xrefs.length})</h3>
            {xr.xrefs.length === 0 && <div className="dim">none</div>}
            {xr.xrefs.map(r => (
              <div key={r.from + r.kind} className="it" onClick={() => go(r.from)}>
                <span className="k">{r.kind}</span> <span className="a">{r.from}</span> <span className="n">{r.func_name}</span> <span className="k">{r.text}</span>
              </div>
            ))}
          </>
        )}
        {func && (
          <>
            <h3>Function</h3>
            <div className="kv"><div>name</div><div className={func.prov ? "prov" : ""}>{func.name}{func.prov ? "?" : ""}</div><div>addr</div><div>{func.addr}</div><div>size</div><div>{func.size}</div><div>blocks</div><div>{func.blocks.length}</div></div>
            {func.prov && (
              <div className="sugg">
                <div><span className="k">AI name</span> <b>{func.prov.name}</b> <span className="k">{Math.round(func.prov.confidence * 100)}%</span></div>
                {func.prov.reason && <div className="dim">{func.prov.reason}</div>}
                <div><button onClick={() => resolve(func.addr, true)}>Accept</button> <button onClick={() => resolve(func.addr, false)}>Reject</button></div>
              </div>
            )}
            {func.vars.length > 0 && (
              <>
                <h3>Variables (AI)</h3>
                {func.vars.map(v => (
                  <div key={v.slot} className="it" title={v.reason}>
                    <span className="a">{v.slot}</span> <span className="n prov">{v.name}?</span> <span className="k">{Math.round(v.confidence * 100)}%</span>{" "}
                    <button className="mini" onClick={() => resolve(func.addr, true, v.slot)}>✓</button>{" "}
                    <button className="mini" onClick={() => resolve(func.addr, false, v.slot)}>✕</button>
                  </div>
                ))}
              </>
            )}
            <h3>Calls ({func.callees.length})</h3>
            {func.callees.map(c => <div key={c.addr} className="it" onClick={() => go(c.addr)}><span className="n">{c.name ?? c.addr}</span> <span className="a">{c.addr}</span></div>)}
            <h3>Called by ({func.callers.length})</h3>
            {func.callers.map(c => <div key={c.addr} className="it" onClick={() => go(c.addr)}><span className="n">{c.name ?? c.addr}</span> <span className="a">{c.addr}</span></div>)}
          </>
        )}
        <h3>Program</h3>
        <div className="kv">
          <div>format</div><div>{info.format}</div>
          <div>arch</div><div>{info.arch} ({info.bits}-bit {info.endian})</div>
          <div>entry</div><div><span className="tok addr" onClick={() => go(info.entry)}>{info.entry}</span></div>
          <div>base</div><div>{info.base}</div>
          <div>size</div><div>{info.file_size.toLocaleString()} bytes</div>
          <div>functions</div><div>{info.counts.functions}</div>
          <div>imports</div><div>{info.counts.imports}</div>
          <div>strings</div><div>{info.counts.strings}</div>
          <div>project</div><div>{info.persistent ? "saved next to file" : "in memory"}</div>
        </div>
        {info.libraries.length > 0 && (<><h3>Libraries</h3>{info.libraries.map(l => <div key={l} className="it">{l}</div>)}</>)}
      </div>
    </section>
  );
}
