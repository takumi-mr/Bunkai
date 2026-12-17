// The emulator (crates/bunkai-emu) as a WebAssembly module. Its memory is the only
// memory the emulated program can touch, so it runs sandboxed by construction.
//
// The module has a plain C interface (see crates/bunkai-emu/src/ffi.rs): handles for
// machines, a scratch buffer for anything larger than a number, and 64-bit values as
// BigInt. Every Emulator has an instance of its own.
import wasmUrl from "./bunkai_emu.wasm?url";

interface Exports {
  memory: WebAssembly.Memory;
  emu_scratch(len: number): number;
  emu_new(len: number): number;
  emu_free(h: number): void;
  emu_reset(h: number, pc: bigint, sp: bigint): void;
  emu_map(h: number, addr: bigint, len: bigint): number;
  emu_load(h: number, addr: bigint, len: number): number;
  emu_write(h: number, addr: bigint, len: number): number;
  emu_read(h: number, addr: bigint, len: number): number;
  emu_run(h: number, max: number): number;
  emu_history(h: number, limit: number): void;
  emu_history_len(h: number): number;
  emu_back(h: number, max: number): number;
  emu_goal(h: number, kind: number, addr: bigint): void;
  emu_info(h: number): bigint;
  emu_steps(h: number): bigint;
  emu_pc(h: number): bigint;
  emu_set_pc(h: number, pc: bigint): void;
  emu_bits(h: number): number;
  emu_reg_count(h: number): number;
  emu_reg(h: number, i: number): bigint;
  emu_set_reg(h: number, i: number, v: bigint): void;
  emu_reg_names(h: number): number;
  emu_output(h: number): number;
  emu_breakpoint(h: number, addr: bigint, on: number): void;
  emu_clear_breakpoints(h: number): void;
  emu_watch(h: number, addr: bigint, len: bigint, mode: number): void;
  emu_clear_watches(h: number): void;
}

/** Why a run returned: the order of `Stop` in the Rust crate. */
export const STOPS = [
  "limit",
  "breakpoint",
  "watch",
  "exited",
  "fault",
  "illegal",
  "trap",
  "misaligned",
  "reached",
  "history",
  "divide",
  "import",
] as const;
export type StopKind = (typeof STOPS)[number];

/** where the next runs head for, besides breakpoints: see `Goal` in the Rust crate */
export type Goal = "none" | "over" | "out" | { to: bigint };

/** bytes of the memory view: 16 per row */
export const MEM_BYTES = 256;

/** what a watchpoint reacts to */
export const WATCH_READ = 1;
export const WATCH_WRITE = 2;

let compiled: Promise<WebAssembly.Module> | undefined;

function compile(): Promise<WebAssembly.Module> {
  // fetched as bytes: the desktop app's URL scheme does not promise the wasm MIME type
  compiled ??= fetch(wasmUrl)
    .then(r => {
      if (!r.ok) throw new Error(`emulator module: HTTP ${r.status}`);
      return r.arrayBuffer();
    })
    .then(b => WebAssembly.compile(b));
  compiled.catch(() => (compiled = undefined));
  return compiled;
}

const text = new TextDecoder();

export class Emulator {
  readonly bits: number;
  readonly names: string[];

  private x: Exports;
  private h: number;

  private constructor(x: Exports, h: number) {
    this.x = x;
    this.h = h;
    this.bits = x.emu_bits(h);
    this.names = this.string(x.emu_reg_names(h)).split("\n");
  }

  /** a machine for an architecture (`riscv32`), or null when it cannot be emulated */
  static async create(arch: string): Promise<Emulator | null> {
    const x = (await WebAssembly.instantiate(await compile(), {})).exports as unknown as Exports;
    const name = new TextEncoder().encode(arch);
    // the address first: asking for room may grow the memory, which replaces its buffer
    const at = x.emu_scratch(name.length);
    new Uint8Array(x.memory.buffer, at, name.length).set(name);
    const h = x.emu_new(name.length);
    return h ? new Emulator(x, h) : null;
  }

  /** the scratch buffer as it is now: the memory may have grown since the last call */
  private scratch(len: number): Uint8Array {
    const at = this.x.emu_scratch(len);
    return new Uint8Array(this.x.memory.buffer, at, len);
  }

  private string(len: number): string {
    return text.decode(this.scratch(len).slice());
  }

  /** zero-filled memory */
  map(addr: bigint, len: bigint): boolean {
    return this.x.emu_map(this.h, addr, len) === 1;
  }

  /** put bytes into memory (it is mapped as needed) */
  load(addr: bigint, bytes: Uint8Array): boolean {
    this.scratch(bytes.length).set(bytes);
    return this.x.emu_load(this.h, addr, bytes.length) === 1;
  }

  /** change mapped memory, as the user does */
  write(addr: bigint, bytes: Uint8Array): boolean {
    this.scratch(bytes.length).set(bytes);
    return this.x.emu_write(this.h, addr, bytes.length) === 1;
  }

  /** the mapped bytes of the range: fewer than asked for when it leaves the memory */
  read(addr: bigint, len: number): Uint8Array {
    this.scratch(len);
    return this.scratch(this.x.emu_read(this.h, addr, len)).slice();
  }

  reset(pc: bigint, sp: bigint) {
    this.x.emu_reset(this.h, pc, sp);
  }
  /** execute up to `max` instructions; returns the index into `STOPS` */
  run(max: number): StopKind {
    return STOPS[this.x.emu_run(this.h, max)] ?? "fault";
  }
  /** keep the last `limit` instructions to go back over (0: none) */
  setHistory(limit: number) {
    this.x.emu_history(this.h, limit);
  }
  /** how many instructions `back` can still go back over */
  historyLength(): number {
    return this.x.emu_history_len(this.h);
  }
  /** go back over up to `max` instructions; `history` means there is no more to go back over */
  back(max: number): StopKind {
    return STOPS[this.x.emu_back(this.h, max)] ?? "fault";
  }
  /** make the next runs head for a goal; they end with the stop `reached` */
  setGoal(goal: Goal) {
    if (typeof goal === "object") this.x.emu_goal(this.h, 3, goal.to);
    else this.x.emu_goal(this.h, goal === "over" ? 1 : goal === "out" ? 2 : 0, 0n);
  }
  /** the address, word or exit code that goes with the last stop */
  info(): bigint {
    return this.x.emu_info(this.h);
  }
  steps(): bigint {
    return this.x.emu_steps(this.h);
  }
  pc(): bigint {
    return this.x.emu_pc(this.h);
  }
  setPc(pc: bigint) {
    this.x.emu_set_pc(this.h, pc);
  }
  reg(i: number): bigint {
    // Wasm i64 results cross the JS boundary as signed BigInts, including SIMD masks.
    return BigInt.asUintN(this.bits, this.x.emu_reg(this.h, i));
  }
  setReg(i: number, v: bigint) {
    this.x.emu_set_reg(this.h, i, v);
  }
  regs(): bigint[] {
    return this.names.map((_, i) => this.reg(i));
  }
  /** what the program printed since the last call */
  output(): Uint8Array {
    return this.scratch(this.x.emu_output(this.h)).slice();
  }
  setBreakpoint(addr: bigint, on: boolean) {
    this.x.emu_breakpoint(this.h, addr, on ? 1 : 0);
  }
  clearBreakpoints() {
    this.x.emu_clear_breakpoints(this.h);
  }
  watch(addr: bigint, len: bigint, mode: number) {
    this.x.emu_watch(this.h, addr, len, mode);
  }
  clearWatches() {
    this.x.emu_clear_watches(this.h);
  }

  free() {
    this.x.emu_free(this.h);
  }
}
