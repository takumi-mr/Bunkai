import { useEffect, useRef } from "react";
import { useStore } from "../store";

export function PromptModal() {
  const prompt = useStore(s => s.prompt);
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    ref.current?.focus();
    ref.current?.select();
  }, [prompt]);
  if (!prompt) return null;
  return (
    <div className="overlay top" onClick={e => e.target === e.currentTarget && prompt.resolve(null)}>
      <div className="card" style={{ minWidth: 480 }}>
        <h2>{prompt.title}</h2>
        <input
          ref={ref}
          className="wide"
          defaultValue={prompt.value}
          onKeyDown={e => {
            e.stopPropagation();
            if (e.key === "Enter") prompt.resolve((e.target as HTMLInputElement).value);
            if (e.key === "Escape") prompt.resolve(null);
          }}
        />
        <div className="hint">{prompt.hint}</div>
      </div>
    </div>
  );
}
