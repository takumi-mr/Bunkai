import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { big } from "../util";
import { api } from "../api";
import { useStore } from "../store";
import type { Decompiled, FieldRef, StructRef } from "../types";

const KEYWORDS = new Set([
  "if",
  "else",
  "while",
  "do",
  "for",
  "switch",
  "case",
  "default",
  "break",
  "continue",
  "return",
  "goto",
  "sizeof",
  // Java
  "new",
  "throw",
  "try",
  "catch",
  "finally",
  "this",
  "super",
  "instanceof",
  "null",
  "true",
  "false",
  "public",
  "private",
  "protected",
  "static",
  "final",
  "synchronized",
]);
const TYPES = new Set([
  "void",
  "char",
  "bool",
  "short",
  "int",
  "long",
  "signed",
  "int8_t",
  "int16_t",
  "int32_t",
  "int64_t",
  "uint8_t",
  "uint16_t",
  "uint32_t",
  "uint64_t",
  "__int128",
  "unsigned",
  "boolean",
  "byte",
  "float",
  "double",
]);
const TOKEN =
  /(\/\*.*?\*\/|\/\/.*)|("(?:[^"\\]|\\.)*")|(\b0x[0-9a-fA-F]+\b|\b\d+\b)|([A-Za-z_$][\w$]*(?:::[A-Za-z_$][\w$]*)*)/g;

type EditStruct = (struct: string, what: "name" | "type", field?: FieldRef) => void;
type LineProps = {
  text: string;
  d: Decompiled;
  go: (a: string) => void;
  rename: (slot: string, current: string) => void;
  editStruct: EditStruct;
};

/** A field declaration of structure `st`: its type and its name can be edited. */
function FieldLine({ st, ...p }: LineProps & { st: StructRef }) {
  const { t } = useTranslation();
  const m = /^(\s+)(.*?)([A-Za-z_]\w*);$/.exec(p.text);
  const field = m && st.fields.find(f => f.name === m[3]);
  if (!m || !field) return <Line {...p} />;
  const type = m[2].trimEnd();
  return (
    <>
      {m[1]}
      <span
        className="c-edit"
        title={t("decompile.retypeHint")}
        onDoubleClick={() => p.editStruct(st.name, "type", field)}
      >
        <Line {...p} text={type} />
      </span>
      {m[2].slice(type.length)}
      <span
        className="c-edit"
        title={t("decompile.renameHint")}
        onDoubleClick={() => p.editStruct(st.name, "name", field)}
      >
        {field.name}
      </span>
      ;
    </>
  );
}

/** One line of pseudo-C as coloured spans; identifiers that are functions of the binary are links. */
function Line({ text, d, go, rename, editStruct }: LineProps) {
  const { t } = useTranslation();
  const { links, names, vars } = d;
  const label = (n: { name: string; prov: boolean }) => n.name + (n.prov ? "?" : "");
  const out: React.ReactNode[] = [];
  let last = 0;
  let k = 0;
  for (const m of text.matchAll(TOKEN)) {
    const i = m.index ?? 0;
    if (i > last) out.push(text.slice(last, i));
    const [tok, cmt, str, num, id] = m;
    const before = text.slice(0, i);
    const struct = id && before.endsWith("struct ") ? d.structs.find(s => s.name === id) : undefined;
    // a use `p->name` says which field it is only if one structure has the name
    const owners =
      id && before.endsWith("->")
        ? d.structs.flatMap(s => s.fields.filter(f => f.name === id).map(f => [s, f] as const))
        : [];
    if (struct) {
      out.push(
        <span
          key={k++}
          className="c-edit"
          title={t("decompile.renameHint")}
          onDoubleClick={() => editStruct(struct.name, "name")}
        >
          {tok}
        </span>,
      );
    } else if (id && before.endsWith("->")) {
      const [owner] = owners;
      out.push(
        owners.length === 1 ? (
          <span
            key={k++}
            className="c-edit"
            title={t("decompile.renameHint")}
            onDoubleClick={() => editStruct(owner[0].name, "name", owner[1])}
          >
            {tok}
          </span>
        ) : (
          tok
        ),
      );
    } else if (cmt)
      out.push(
        <span key={k++} className="c-cmt">
          {tok}
        </span>,
      );
    else if (str)
      out.push(
        <span key={k++} className="c-str">
          {tok}
        </span>,
      );
    else if (num)
      out.push(
        <span key={k++} className="num">
          {tok}
        </span>,
      );
    else if (id && KEYWORDS.has(id))
      out.push(
        <span key={k++} className="c-kw">
          {tok}
        </span>,
      );
    else if (id && TYPES.has(id))
      out.push(
        <span key={k++} className="c-ty">
          {tok}
        </span>,
      );
    else if (id && vars[id]) {
      const v = vars[id];
      out.push(
        <span
          key={k++}
          className={"c-var" + (v.prov ? " prov" : "")}
          title={`${v.slot}${v.reason ? " — " + v.reason : ""}  ${t("decompile.nameVariableHint")}`}
          onDoubleClick={() => rename(v.slot, v.name ?? "")}
        >
          {v.name ? label({ name: v.name, prov: !!v.prov }) : tok}
        </span>,
      );
    } else if (id && (links[id] || names[id])) {
      const n = names[id];
      out.push(
        <span key={k++} className={"tok name" + (n?.prov ? " prov" : "")} onClick={() => go(links[id] ?? n.addr)}>
          {n ? label(n) : tok}
        </span>,
      );
    } else if (id && /^(loc_|bb_)/.test(id))
      out.push(
        <span key={k++} className="c-lbl">
          {tok}
        </span>,
      );
    else out.push(tok);
    last = i + tok.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return <>{out}</>;
}

export function DecompileView() {
  const { t } = useTranslation();
  const { func, rev, cur, go, select, showToast, renameVar, editStruct, addStructField } = useStore();
  const addr = func && !func.thunk ? func.addr : null;
  const key = addr ? `${addr}:${rev}` : null;
  const [res, setRes] = useState<{ key: string; d: Decompiled | null; err: string | null } | null>(null);
  const d = key && res?.key === key ? res.d : null;
  const err = key && res?.key === key ? res.err : null;
  const busy = key !== null && res?.key !== key;

  useEffect(() => {
    if (!addr || !key) return;
    let alive = true;
    api
      .decompile(addr)
      .then(r => {
        if (alive) setRes({ key, d: r, err: null });
      })
      .catch(e => {
        if (alive) setRes({ key, d: null, err: (e as Error).message });
      });
    return () => {
      alive = false;
    };
  }, [addr, key]);

  const lines = useMemo(() => (d ? d.c.replace(/\n+$/, "").split("\n") : []), [d]);

  // for each line, the structure whose declaration it is part of
  const declares = useMemo(() => {
    let inside: StructRef | undefined;
    return lines.map(l => {
      const open = /^struct (\w+) \{$/.exec(l);
      if (open) inside = d?.structs.find(s => s.name === open[1]);
      else if (l === "};") inside = undefined;
      return inside;
    });
  }, [d, lines]);

  // lines made from the instruction selected in the listing: those at the nearest address at or before it
  const active = useMemo(() => {
    const on = new Set<number>();
    if (!d || !cur) return on;
    const c = big(cur);
    let best: bigint | null = null;
    d.lines.forEach(a => {
      if (a && big(a) <= c && (best === null || big(a) > best)) best = big(a);
    });
    if (best !== null)
      d.lines.forEach((a, i) => {
        if (a && big(a) === best) on.add(i);
      });
    return on;
  }, [d, cur]);

  const firstIdx = active.size ? Math.min(...active) : -1;
  const first = useRef<HTMLDivElement>(null);
  useEffect(() => {
    first.current?.scrollIntoView({ block: "nearest" });
  }, [active, d]);

  if (!func) return <div className="empty">{t("common.openToStart")}</div>;
  return (
    <div className="view decomp">
      <div className="dbar">
        <span>
          {func.name} @ {func.addr}
        </span>
        {d && (
          <span className={d.gotos ? "warn" : "dim"}>{d.gotos ? `${d.gotos} goto` : t("decompile.structured")}</span>
        )}
        {busy && <span className="dim">{t("decompile.busy")}</span>}
        <span className="grow" />
        {/* the language and data model choices are about native code */}
        {d && d.lang_used !== "java" && (
          <select
            value={d.lang}
            title={t("decompile.langTitle", { id: d.lang_detected.id, score: d.lang_detected.score })}
            onChange={e =>
              api
                .setLang(e.target.value)
                .then(() => useStore.getState().refresh())
                .catch(x => showToast((x as Error).message))
            }
          >
            <option value="auto">{t("decompile.langAuto", { id: d.lang_detected.id })}</option>
            {d.langs.map(l => (
              <option key={l.id} value={l.id}>
                {t("decompile.lang", { name: l.name })}
              </option>
            ))}
          </select>
        )}
        {d && d.lang_used !== "java" && (
          <select
            value={d.types}
            title={t("decompile.typesTitle", { model: d.detected })}
            onChange={e =>
              api
                .setDataModel(e.target.value)
                .then(() => useStore.getState().refresh())
                .catch(x => showToast((x as Error).message))
            }
          >
            <option value="auto">{t("decompile.typesAuto", { model: d.detected })}</option>
            <option value="fixed">{t("decompile.types", { model: "int32_t…" })}</option>
            {["lp64", "llp64", "ilp32", "ip16l32"].map(m => (
              <option key={m} value={m}>
                {t("decompile.types", { model: m })}
              </option>
            ))}
          </select>
        )}
        {d && (
          <button onClick={() => navigator.clipboard.writeText(d.c).then(() => showToast(t("decompile.copied")))}>
            {t("decompile.copy")}
          </button>
        )}
      </div>
      {func.thunk ? (
        <div className="empty">{t("decompile.thunk", { target: func.thunk })}</div>
      ) : (
        err && <div className="empty">{err}</div>
      )}
      {d && (
        <pre className="code">
          {lines.map((l, i) => {
            const a = d.lines[i];
            const on = active.has(i);
            const st = declares[i];
            const line = { text: l, d, go: (x: string) => go(x), rename: renameVar, editStruct };
            return (
              <div
                key={i}
                ref={i === firstIdx ? first : undefined}
                className={"cl" + (on ? " sel" : "") + (a ? " mapped" : "")}
                title={a ? t("decompile.selectLine", { addr: a }) : undefined}
                onClick={() => a && select(a)}
              >
                <span className="ln">{i + 1}</span>
                <span className="la">{a ? a.replace(/^0x/, "") : ""}</span>
                <span>
                  {st ? <FieldLine st={st} {...line} /> : <Line {...line} />}
                  {st && l === `struct ${st.name} {` && (
                    <>
                      {" "}
                      <button type="button" onClick={() => addStructField(st.name)}>
                        {t("decompile.addField")}
                      </button>
                    </>
                  )}
                </span>
              </div>
            );
          })}
        </pre>
      )}
    </div>
  );
}
