// The emulator as the page sees it: a machine that lives in a Web Worker (worker.ts), so
// that every call is asynchronous. Calls are answered in the order they were made, except
// that `pause` and the breakpoint calls are served while a run is going.
import type { Goal } from "./emu";
import type { Outcome, Snapshot } from "./worker";

export type { Outcome, Snapshot };

interface Pending {
  resolve(value: unknown): void;
  reject(error: Error): void;
  progress?: (s: Snapshot) => void;
}

export class RemoteEmulator {
  bits: number;
  names: string[];

  private worker: Worker;
  private next = 1;
  private pending = new Map<number, Pending>();
  private dead = false;

  private constructor(worker: Worker, bits: number, names: string[]) {
    this.worker = worker;
    this.bits = bits;
    this.names = names;
    worker.onmessage = ev => {
      const m = ev.data as { id: number; value?: unknown; error?: string; progress?: Snapshot };
      const p = this.pending.get(m.id);
      if (!p) return;
      if (m.progress) return p.progress?.(m.progress);
      this.pending.delete(m.id);
      if (m.error !== undefined) p.reject(new Error(m.error));
      else p.resolve(m.value);
    };
    worker.onerror = ev => this.fail(new Error(ev.message || "the emulator stopped"));
  }

  /** a machine for an architecture (`riscv32`), or null when it cannot be emulated */
  static async create(arch: string): Promise<RemoteEmulator | null> {
    const worker = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
    const e = new RemoteEmulator(worker, 0, []);
    try {
      const made = await e.call<{ bits: number; names: string[] } | null>("create", [arch]);
      if (!made) {
        worker.terminate();
        return null;
      }
      return Object.assign(e, made);
    } catch (err) {
      worker.terminate();
      throw err;
    }
  }

  private call<T>(op: string, args: unknown[] = [], progress?: (s: Snapshot) => void): Promise<T> {
    if (this.dead) return Promise.reject(new Error("closed"));
    const id = this.next++;
    const w = this.worker;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject, progress });
      w.postMessage({ id, op, args });
    });
  }

  private fail(err: Error) {
    for (const p of this.pending.values()) p.reject(err);
    this.pending.clear();
  }

  map(addr: bigint, len: bigint) {
    return this.call<boolean>("map", [addr, len]);
  }
  load(addr: bigint, bytes: Uint8Array) {
    return this.call<boolean>("load", [addr, bytes]);
  }
  reset(pc: bigint, sp: bigint) {
    return this.call<void>("reset", [pc, sp]);
  }
  setPc(pc: bigint) {
    return this.call<void>("setPc", [pc]);
  }
  setReg(i: number, v: bigint) {
    return this.call<void>("setReg", [i, v]);
  }
  setBreakpoint(addr: bigint, on: boolean) {
    return this.call<void>("setBreakpoint", [addr, on]);
  }
  clearBreakpoints() {
    return this.call<void>("clearBreakpoints");
  }
  watch(addr: bigint, len: bigint, mode: number) {
    return this.call<void>("watch", [addr, len, mode]);
  }
  clearWatches() {
    return this.call<void>("clearWatches");
  }
  setHistory(limit: number) {
    return this.call<void>("setHistory", [limit]);
  }
  /** where the memory view starts (what `Snapshot.mem` holds) */
  setMemAddr(addr: bigint) {
    return this.call<void>("memAddr", [addr]);
  }
  snapshot() {
    return this.call<Snapshot>("snapshot");
  }
  /** one instruction */
  step() {
    return this.call<Outcome>("step");
  }
  /** go back over up to `max` instructions */
  back(max: number) {
    return this.call<Outcome>("back", [max]);
  }
  /** Runs towards a goal until something stops it. `progress` gets a snapshot now and then. */
  run(goal: Goal, progress: (s: Snapshot) => void) {
    return this.call<Outcome>("run", [goal], progress);
  }
  /** makes a running `run` return at its next look; the machine is not harmed */
  pause() {
    return this.call<void>("pause");
  }

  free() {
    this.dead = true;
    this.fail(new Error("closed"));
    this.worker.terminate();
  }
}
