// The emulator in a Web Worker: the page stays responsive however long the program runs,
// and breakpoints can be changed while it runs.
//
// The page talks to it through `RemoteEmulator` (remote.ts): a request is
// `{ id, op, args }`, the answer `{ id, value }` or `{ id, error }`. While a run is going,
// `{ id, progress }` carries what the page should show.
import { Emulator, MEM_BYTES, type Goal, type StopKind } from "./emu";

/** everything the page shows, in one message */
export interface Snapshot {
  regs: bigint[];
  pc: bigint;
  steps: bigint;
  info: bigint;
  history: number;
  /** what the program printed since the previous snapshot */
  output: Uint8Array;
  /** the bytes at the memory view's address */
  mem: Uint8Array;
}

export interface Outcome {
  stop: StopKind;
  snap: Snapshot;
}

/** instructions between two looks at the messages that arrived (a pause, a breakpoint) */
const CHUNK = 200_000;

let machine: Emulator | null = null;
let memAddr = 0n;
let pauseRequested = false;

function snapshot(e: Emulator): Snapshot {
  return {
    regs: e.regs(),
    pc: e.pc(),
    steps: e.steps(),
    info: e.info(),
    history: e.historyLength(),
    output: e.output(),
    mem: e.read(memAddr, MEM_BYTES),
  };
}

const tick = () => new Promise<void>(r => setTimeout(r, 0));

async function run(e: Emulator, goal: Goal, post: (s: Snapshot) => void): Promise<Outcome> {
  pauseRequested = false;
  e.setGoal(goal);
  for (;;) {
    const stop = e.run(CHUNK);
    if (stop !== "limit" || pauseRequested) return { stop, snap: snapshot(e) };
    post(snapshot(e));
    // lets the messages that came in meanwhile (pause, breakpoints) be handled
    await tick();
  }
}

/** the methods of the emulator that the page can call as they are */
const PLAIN = new Set([
  "map",
  "load",
  "reset",
  "setPc",
  "setReg",
  "setBreakpoint",
  "clearBreakpoints",
  "watch",
  "clearWatches",
  "setHistory",
]);

async function handle(op: string, args: unknown[], post: (s: Snapshot) => void): Promise<unknown> {
  if (op === "create") {
    machine?.free();
    machine = await Emulator.create(args[0] as string);
    return machine && { bits: machine.bits, names: machine.names };
  }
  const e = machine;
  if (!e) throw new Error("no machine");
  switch (op) {
    case "run":
      return run(e, args[0] as Goal, post);
    case "pause":
      pauseRequested = true;
      return null;
    case "step":
      e.setGoal("none");
      return { stop: e.run(1), snap: snapshot(e) } satisfies Outcome;
    case "back":
      return { stop: e.back(args[0] as number), snap: snapshot(e) } satisfies Outcome;
    case "snapshot":
      return snapshot(e);
    case "memAddr":
      memAddr = args[0] as bigint;
      return null;
    case "free":
      e.free();
      machine = null;
      return null;
  }
  if (PLAIN.has(op)) {
    const f = (e as unknown as Record<string, (...a: unknown[]) => unknown>)[op];
    return f.apply(e, args);
  }
  throw new Error(`unknown operation ${op}`);
}

self.onmessage = (ev: MessageEvent<{ id: number; op: string; args: unknown[] }>) => {
  const { id, op, args } = ev.data;
  handle(op, args, progress => self.postMessage({ id, progress }))
    .then(value => self.postMessage({ id, value }))
    .catch((err: unknown) => self.postMessage({ id, error: err instanceof Error ? err.message : String(err) }));
};
