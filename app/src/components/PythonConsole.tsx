import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useStore } from "../store";

const example = `for f in db.functions()[:10]:
    print(f["addr"], f["name"])`;

interface Result {
  text: string;
  error: boolean;
  truncated?: boolean;
}

export function PythonConsole({ active }: { active: boolean }) {
  const session = useStore(s => s.session);
  const [code, setCode] = useState(example);
  return <Session key={session} active={active} code={code} setCode={setCode} />;
}

function Session({ active, code, setCode }: { active: boolean; code: string; setCode: (code: string) => void }) {
  const { t } = useTranslation();
  const info = useStore(s => s.info);
  const [running, setRunning] = useState(false);
  const [log, setLog] = useState<Result[]>([]);
  const worker = useRef<Worker | null>(null);
  const output = useRef<HTMLDivElement>(null);

  useEffect(() => () => worker.current?.terminate(), []);
  useEffect(() => {
    const el = output.current;
    if (active && el) el.scrollTop = el.scrollHeight;
  }, [active, log]);

  function reset() {
    worker.current?.terminate();
    worker.current = null;
    setRunning(false);
    setLog(running ? [{ text: t("python.stopped"), error: false }] : []);
  }

  function run() {
    if (!info || running || !code.trim()) return;
    const { funcs, syms, strings, func, cur } = useStore.getState();
    setRunning(true);
    const finish = (result: Result) => {
      setLog(prev => [...prev.slice(-19), result]);
      setRunning(false);
    };
    try {
      if (!worker.current) {
        const w = new Worker(new URL("../python/worker.ts", import.meta.url), { type: "module" });
        w.onmessage = ({ data }: MessageEvent<Result>) => {
          if (worker.current === w && typeof data?.text === "string") finish(data);
        };
        w.onerror = e => {
          if (worker.current !== w) return;
          w.terminate();
          worker.current = null;
          finish({ text: e.message || t("python.failed"), error: true });
        };
        worker.current = w;
      }
      worker.current.postMessage({
        indexURL: new URL("/python-runtime/", document.baseURI).href,
        code,
        snapshot: { info, funcs, syms, strings, func, cur },
      });
    } catch (err) {
      finish({ text: String(err), error: true });
    }
  }

  if (!active) return null;
  if (!info) return <div className="side">{t("common.openToStart")}</div>;
  return (
    <div className="python-console">
      <div className="python-actions">
        <button className="python-run" disabled={running || !code.trim()} onClick={run}>
          {t("python.run")}
        </button>
        <button onClick={reset}>{t(running ? "python.stop" : "python.reset")}</button>
        <span className="sp" />
        <span className="dim">{t("python.shortcut")}</span>
      </div>
      <div className="python-hint">{t("python.hint")}</div>
      <textarea
        aria-label={t("python.editor")}
        spellCheck={false}
        value={code}
        onChange={e => setCode(e.target.value)}
        onKeyDown={e => {
          if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
            e.preventDefault();
            run();
          }
        }}
      />
      <div className="python-actions">
        <strong>{t("python.output")}</strong>
        {running && <span role="status">{t("python.running")}</span>}
        <span className="sp" />
        <button onClick={() => setLog([])} disabled={!log.length}>
          {t("python.clear")}
        </button>
      </div>
      <div className="python-output" ref={output} role="log">
        {log.map((result, i) => (
          <pre key={i} className={result.error ? "error" : ""}>
            {result.text || t("python.done")}
            {result.truncated && t("python.truncated")}
          </pre>
        ))}
      </div>
      <div className="python-hint">{t("python.notice")}</div>
    </div>
  );
}
