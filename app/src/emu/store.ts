// The state of the emulator panel: one machine for the open file, stepped by the
// user, with the listing following its pc.
import { create } from "zustand";
import { api } from "../api";
import i18n from "../i18n";
import { useStore } from "../store";
import { hex } from "../util";
import { Emulator, type Goal, type StopKind, WATCH_WRITE } from "./emu";

const STACK_SIZE = 0x10000n;
/** instructions between two looks at the UI while running */
const CHUNK = 200_000;
/** bytes of the memory view: 16 per row */
export const MEM_BYTES = 256;
const OUTPUT_LIMIT = 1 << 16;
/** instructions that can be gone back over */
const HISTORY = 500_000;

/** top of the stack of a program that starts without an operating system */
const stackTop = (bits: number) => (bits <= 32 ? 0x8000_0000n : 0x7fff_ffff_0000n);

export interface Watch {
  addr: bigint;
  len: number;
  mode: number;
}

interface EmuState {
  open: boolean;
  status: "off" | "loading" | "ready" | "running" | "error";
  error: string | null;
  bits: number;
  names: string[];
  regs: bigint[];
  /** the registers before the last step or run, to show what changed */
  prev: bigint[];
  pc: bigint;
  steps: bigint;
  /** instructions that can be gone back over */
  history: number;
  /** why the last run stopped (null: not run yet, or it was a single step) */
  stop: StopKind | null;
  info: bigint;
  output: string;
  /** addresses as `0x...`, the same spelling the listing uses */
  breakpoints: string[];
  watches: Watch[];
  memAddr: bigint;
  mem: Uint8Array;
  prevMem: Uint8Array;

  toggle(): Promise<void>;
  close(): void;
  /** load the program again and go back to its entry */
  reset(): Promise<void>;
  step(): void;
  /** undo the last instruction, or go back until a breakpoint */
  back(untilBreakpoint?: boolean): void;
  /** one instruction; a call runs until it returns */
  stepOver(): void;
  /** until the current function returns */
  stepOut(): void;
  /** until the pc is `addr` (or something else stops it first) */
  runTo(addr: string): void;
  /** continue from another instruction */
  setPc(addr: string): void;
  run(): void;
  pause(): void;
  toggleBreakpoint(addr: string): void;
  addWatch(addr: bigint, len: number, mode?: number): void;
  removeWatch(index: number): void;
  setMemAddr(addr: bigint): void;
  editReg(index: number): Promise<void>;
}

let machine: Emulator | null = null;
let pauseRequested = false;

const fromHex = (s: string) => {
  const out = new Uint8Array(s.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
};

const empty = {
  names: [] as string[],
  regs: [] as bigint[],
  prev: [] as bigint[],
  pc: 0n,
  steps: 0n,
  history: 0,
  stop: null,
  info: 0n,
  output: "",
  mem: new Uint8Array(),
  prevMem: new Uint8Array(),
};

export const useEmu = create<EmuState>((set, get) => {
  const sync = (stop: StopKind | null) => {
    if (!machine) return;
    const e = machine;
    const s = get();
    const regs = e.regs();
    const mem = e.read(s.memAddr, MEM_BYTES);
    const out = e.output();
    const output = out.length ? (s.output + new TextDecoder().decode(out)).slice(-OUTPUT_LIMIT) : s.output;
    set({
      regs,
      prev: s.regs.length ? s.regs : regs,
      pc: e.pc(),
      steps: e.steps(),
      history: e.historyLength(),
      stop,
      info: e.info(),
      output,
      prevMem: s.mem.length === mem.length ? s.mem : mem,
      mem,
    });
  };

  /** make the listing show the instruction about to run */
  const follow = () => {
    void useStore.getState().go(hex(get().pc), false);
  };

  const boot = async () => {
    machine?.free();
    machine = null;
    const info = useStore.getState().info;
    if (!info) return set({ status: "error", error: i18n.t("emu.noFile") });
    set({ status: "loading", error: null, ...empty });
    try {
      const e = await Emulator.create(info.arch);
      if (!e) return set({ status: "error", error: i18n.t("emu.unsupported", { arch: info.arch }) });
      const image = await api.image();
      for (const seg of image.segments) {
        const addr = BigInt(seg.addr);
        if (!e.map(addr, BigInt(seg.size))) throw new Error(i18n.t("emu.tooLarge"));
        if (seg.bytes) e.load(addr, fromHex(seg.bytes));
      }
      const top = stackTop(e.bits);
      e.map(top - STACK_SIZE, STACK_SIZE);
      e.reset(BigInt(image.entry), top);
      e.setHistory(HISTORY);
      for (const b of get().breakpoints) e.setBreakpoint(BigInt(b), true);
      for (const w of get().watches) e.watch(w.addr, BigInt(w.len), w.mode);
      machine = e;
      const sp = e.names.indexOf("sp");
      set({ status: "ready", bits: e.bits, names: e.names, memAddr: sp >= 0 ? e.reg(sp) - 0x40n : top - 0x40n });
      sync(null);
      set({ prev: get().regs });
      follow();
    } catch (err) {
      set({ status: "error", error: i18n.t("emu.failed", { message: (err as Error).message }) });
    }
  };

  const finish = (stop: StopKind) => {
    // reaching a goal is not worth a message: the pc says it
    sync(stop === "limit" || stop === "reached" ? null : stop);
    // exited and faulted machines stay readable; running again reports the same stop
    set({ status: "ready" });
    follow();
  };

  /** run in slices (so that the page stays responsive and Pause can get in) towards a goal */
  const start = (goal: Goal) => {
    if (!machine) return;
    pauseRequested = false;
    machine.setGoal(goal);
    set({ status: "running" });
    const slice = () => {
      if (!machine || get().status !== "running") return;
      const stop = machine.run(CHUNK);
      if (stop === "limit" && !pauseRequested) {
        sync(null);
        setTimeout(slice, 0);
      } else {
        finish(stop);
      }
    };
    setTimeout(slice, 0);
  };

  return {
    open: false,
    status: "off",
    error: null,
    bits: 32,
    breakpoints: [],
    watches: [],
    memAddr: 0n,
    ...empty,

    async toggle() {
      if (get().open) return get().close();
      set({ open: true });
      useStore.getState().setCTab("listing");
      await boot();
    },
    close() {
      pauseRequested = true;
      machine?.free();
      machine = null;
      set({ open: false, status: "off", error: null, ...empty });
    },
    reset: boot,

    step() {
      if (!machine || get().status !== "ready") return;
      machine.setGoal("none");
      finish(machine.run(1));
    },
    back(untilBreakpoint = false) {
      if (!machine || get().status !== "ready") return;
      finish(machine.back(untilBreakpoint ? 0xffff_ffff : 1));
    },
    stepOver() {
      if (get().status === "ready") start("over");
    },
    stepOut() {
      if (get().status === "ready") start("out");
    },
    runTo(addr) {
      if (get().status === "ready") start({ to: BigInt(addr) });
    },
    setPc(addr) {
      if (!machine || get().status !== "ready") return;
      machine.setPc(BigInt(addr));
      sync(null);
      follow();
    },
    run() {
      if (get().status === "ready") start("none");
    },
    pause() {
      pauseRequested = true;
    },

    toggleBreakpoint(addr) {
      addr = hex(addr);
      const on = !get().breakpoints.includes(addr);
      set({ breakpoints: on ? [...get().breakpoints, addr] : get().breakpoints.filter(a => a !== addr) });
      machine?.setBreakpoint(BigInt(addr), on);
    },
    addWatch(addr, len, mode = WATCH_WRITE) {
      set({ watches: [...get().watches, { addr, len, mode }] });
      machine?.watch(addr, BigInt(len), mode);
    },
    removeWatch(index) {
      const watches = get().watches.filter((_, i) => i !== index);
      set({ watches });
      machine?.clearWatches();
      for (const w of watches) machine?.watch(w.addr, BigInt(w.len), w.mode);
    },
    setMemAddr(addr) {
      set({ memAddr: addr & ~0xfn, mem: new Uint8Array(), prevMem: new Uint8Array() });
      sync(get().stop);
    },
    async editReg(index) {
      if (!machine) return;
      const name = get().names[index];
      const v = await useStore.getState().ask(i18n.t("emu.editRegister", { name }), hex(get().regs[index]));
      if (v === null) return;
      try {
        machine.setReg(index, BigInt(v.trim()));
      } catch {
        useStore.getState().showToast(i18n.t("emu.badValue"));
        return;
      }
      sync(get().stop);
    },
  };
});

// another file: the machine, the breakpoints and the watchpoints belong to the old one
useStore.subscribe((s, p) => {
  if (s.info?.path !== p.info?.path && useEmu.getState().open) {
    useEmu.setState({ breakpoints: [], watches: [] });
    void useEmu.getState().reset();
  }
});
