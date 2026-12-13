// The state of the emulator panel: one machine for the open file, stepped by the
// user, with the listing following its pc.
import { create } from "zustand";
import { api } from "../api";
import i18n from "../i18n";
import { useStore } from "../store";
import { hex } from "../util";
import { type Goal, MEM_BYTES, type StopKind, WATCH_WRITE } from "./emu";
import { RemoteEmulator, type Snapshot } from "./remote";

export { MEM_BYTES };

const STACK_SIZE = 0x10000n;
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
  setPc(addr: string): Promise<void>;
  run(): void;
  pause(): void;
  toggleBreakpoint(addr: string): void;
  addWatch(addr: bigint, len: number, mode?: number): void;
  removeWatch(index: number): void;
  setMemAddr(addr: bigint): Promise<void>;
  editReg(index: number): Promise<void>;
}

/** the machine lives in a worker; every call to it is asynchronous */
let machine: RemoteEmulator | null = null;
/** which boot is the current one: an older one that finishes late is dropped */
let bootId = 0;
/** an instruction-level command is in flight */
let busy = false;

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
  /** show what the machine looks like now */
  const apply = (snap: Snapshot, stop: StopKind | null) => {
    const s = get();
    const output = snap.output.length
      ? (s.output + new TextDecoder().decode(snap.output)).slice(-OUTPUT_LIMIT)
      : s.output;
    set({
      regs: snap.regs,
      prev: s.regs.length ? s.regs : snap.regs,
      pc: snap.pc,
      steps: snap.steps,
      history: snap.history,
      stop,
      info: snap.info,
      output,
      prevMem: s.mem.length === snap.mem.length ? s.mem : snap.mem,
      mem: snap.mem,
    });
  };

  /** looks at the machine again (after a change from outside) */
  const refresh = async () => {
    const e = machine;
    if (!e) return;
    try {
      const snap = await e.snapshot();
      if (machine === e) apply(snap, get().stop);
    } catch {
      // the machine was closed meanwhile
    }
  };

  /** make the listing show the instruction about to run */
  const follow = () => {
    void useStore.getState().go(hex(get().pc), false);
  };

  const fail = (e: RemoteEmulator, err: unknown) => {
    if (machine !== e) return;
    set({ status: "error", error: i18n.t("emu.failed", { message: (err as Error).message }) });
  };

  const boot = async () => {
    const id = ++bootId;
    machine?.free();
    machine = null;
    busy = false;
    const info = useStore.getState().info;
    if (!info) return set({ status: "error", error: i18n.t("emu.noFile") });
    set({ status: "loading", error: null, ...empty });
    let e: RemoteEmulator | null = null;
    try {
      e = await RemoteEmulator.create(info.arch);
      if (id !== bootId) return e?.free();
      if (!e) return set({ status: "error", error: i18n.t("emu.unsupported", { arch: info.arch }) });
      const image = await api.image();
      if (id !== bootId) return e.free();
      for (const seg of image.segments) {
        const addr = BigInt(seg.addr);
        if (!(await e.map(addr, BigInt(seg.size)))) throw new Error(i18n.t("emu.tooLarge"));
        if (seg.bytes) await e.load(addr, fromHex(seg.bytes));
      }
      const top = stackTop(e.bits);
      await e.map(top - STACK_SIZE, STACK_SIZE);
      await e.reset(BigInt(image.entry), top);
      await e.setHistory(HISTORY);
      for (const b of get().breakpoints) await e.setBreakpoint(BigInt(b), true);
      for (const w of get().watches) await e.watch(w.addr, BigInt(w.len), w.mode);
      const sp = e.names.indexOf("sp");
      const regs = (await e.snapshot()).regs;
      const memAddr = (sp >= 0 ? regs[sp] : top) - 0x40n;
      await e.setMemAddr(memAddr);
      const snap = await e.snapshot();
      if (id !== bootId) return e.free();
      machine = e;
      set({ status: "ready", bits: e.bits, names: e.names, memAddr });
      apply(snap, null);
      set({ prev: get().regs });
      follow();
    } catch (err) {
      if (id !== bootId) return e?.free();
      e?.free();
      set({ status: "error", error: i18n.t("emu.failed", { message: (err as Error).message }) });
    }
  };

  const finish = (stop: StopKind, snap: Snapshot) => {
    // reaching a goal is not worth a message: the pc says it
    apply(snap, stop === "limit" || stop === "reached" ? null : stop);
    // exited and faulted machines stay readable; running again reports the same stop
    set({ status: "ready" });
    follow();
  };

  /** one quick command that ends with a stop and a snapshot */
  const once = async (f: (e: RemoteEmulator) => Promise<{ stop: StopKind; snap: Snapshot }>) => {
    const e = machine;
    if (!e || busy || get().status !== "ready") return;
    busy = true;
    try {
      const r = await f(e);
      if (machine === e) finish(r.stop, r.snap);
    } catch (err) {
      fail(e, err);
    } finally {
      busy = false;
    }
  };

  /** run towards a goal; the page stays responsive and Pause and breakpoint changes get in */
  const start = async (goal: Goal) => {
    const e = machine;
    if (!e || busy || get().status !== "ready") return;
    busy = true;
    set({ status: "running" });
    try {
      const r = await e.run(goal, snap => machine === e && apply(snap, null));
      if (machine === e) finish(r.stop, r.snap);
    } catch (err) {
      fail(e, err);
    } finally {
      busy = false;
    }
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
      bootId++;
      machine?.free();
      machine = null;
      busy = false;
      set({ open: false, status: "off", error: null, ...empty });
    },
    reset: boot,

    step() {
      void once(e => e.step());
    },
    back(untilBreakpoint = false) {
      void once(e => e.back(untilBreakpoint ? 0xffff_ffff : 1));
    },
    stepOver() {
      void start("over");
    },
    stepOut() {
      void start("out");
    },
    runTo(addr) {
      void start({ to: BigInt(addr) });
    },
    run() {
      void start("none");
    },
    pause() {
      void machine?.pause();
    },
    async setPc(addr) {
      const e = machine;
      if (!e || busy || get().status !== "ready") return;
      await e.setPc(BigInt(addr));
      await refresh();
      follow();
    },

    toggleBreakpoint(addr) {
      addr = hex(addr);
      const on = !get().breakpoints.includes(addr);
      set({ breakpoints: on ? [...get().breakpoints, addr] : get().breakpoints.filter(a => a !== addr) });
      void machine?.setBreakpoint(BigInt(addr), on);
    },
    addWatch(addr, len, mode = WATCH_WRITE) {
      set({ watches: [...get().watches, { addr, len, mode }] });
      void machine?.watch(addr, BigInt(len), mode);
    },
    removeWatch(index) {
      const watches = get().watches.filter((_, i) => i !== index);
      set({ watches });
      const e = machine;
      if (!e) return;
      void e.clearWatches();
      for (const w of watches) void e.watch(w.addr, BigInt(w.len), w.mode);
    },
    async setMemAddr(addr) {
      const memAddr = addr & ~0xfn;
      set({ memAddr, mem: new Uint8Array(), prevMem: new Uint8Array() });
      await machine?.setMemAddr(memAddr);
      await refresh();
    },
    async editReg(index) {
      const e = machine;
      if (!e) return;
      const name = get().names[index];
      const v = await useStore.getState().ask(i18n.t("emu.editRegister", { name }), hex(get().regs[index]));
      if (v === null) return;
      let value: bigint;
      try {
        value = BigInt(v.trim());
      } catch {
        useStore.getState().showToast(i18n.t("emu.badValue"));
        return;
      }
      await e.setReg(index, value);
      await refresh();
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
