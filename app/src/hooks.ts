import { useEffect, useState } from "react";
import { api } from "./api";
import i18n from "./i18n";
import { useStore } from "./store";
import type { PipelineState, RawOptions } from "./types";

const POLL_MS = 250;

export function useOpener() {
  const { loadAll, showToast, setBusy, setWorkspace } = useStore();
  /** `folder`: the path is a directory of sources */
  return async (src: { path: string; folder?: boolean } | { file: File }, raw: RawOptions = {}) => {
    const name = "path" in src ? src.path.split(/[\\/]/).pop() : src.file.name;
    const asSources = "path" in src && !raw.arch && (src.folder || /\.py$/i.test(src.path));
    setBusy(i18n.t("open.analyzing", { name }));
    try {
      // a source tree is not copied into the workspace: it opens where it is
      if ("path" in src && !asSources && useStore.getState().workspace) {
        // the file is copied into the workspace, where its libraries are looked for
        setWorkspace(await api.addToWorkspace(src.path, raw));
        showToast(i18n.t("open.added", { name }));
        await loadAll();
      } else {
        const r = "path" in src ? await api.openPath(src.path, raw) : await api.openFile(src.file, raw);
        await loadAll();
        const { sources } = useStore.getState();
        showToast(
          sources
            ? i18n.t("open.openedSources", { name, count: sources.files.length })
            : i18n.t("open.opened", { name, count: r.functions }),
        );
      }
    } catch (e) {
      const message = (e as Error).message;
      showToast(i18n.t(message === "cancelled" ? "open.cancelled" : "open.failed", { message, name }), 5000);
    } finally {
      setBusy(null);
    }
  };
}

/** the state of the analysis pipeline, polled while `active` */
export function usePipeline(active: boolean): PipelineState | null {
  const [state, setState] = useState<PipelineState | null>(null);
  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      try {
        const s = await api.pipeline();
        if (alive) setState(s);
      } catch {
        // the server may be busy; the next poll tries again
      }
      if (alive && active) timer = setTimeout(tick, POLL_MS);
    };
    tick();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [active]);
  return state;
}
