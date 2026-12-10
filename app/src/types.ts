export type Hex = string; // addresses travel as "0x..." strings (64-bit safe)

export interface Section { name: string; addr: Hex; size: number; offset: Hex; file_size: number; perm: string }
export interface Info {
  path: string; format: string; arch: string; bits: number; endian: string;
  entry: Hex; base: Hex; file_size: number; libraries: string[]; persistent: boolean;
  counts: { functions: number; imports: number; exports: number; symbols: number; strings: number };
  sections: Section[];
}
/** a provisional (AI-proposed) name */
export interface Suggestion { name: string; confidence: number; reason: string; source: string }
export interface VarSuggestion { slot: string; name: string; confidence: number; reason: string }
export interface Suggestions {
  names: { addr: Hex; current: string | null; active: boolean; suggestion: Suggestion }[];
  vars: { func: Hex; slot: string; suggestion: Suggestion }[];
}
export interface FuncSummary { addr: Hex; name: string; size: number; blocks: number; insns: number; thunk: string | null; xrefs: number; prov: Suggestion | null }
export interface Insn {
  a: Hex; b: string; m: string; o: string; f: string;
  t: Hex | null; tn: string | null; lbl: string | null; ac: string | null; c: string | null; x: number;
  /** the target name `tn` is provisional */
  tp?: boolean;
  /** provisional variable names of stack slots used here, e.g. "rbp-0x14=count?" */
  vn?: string | null;
}
export interface Block { start: Hex; end: Hex; succs: Hex[]; insns: Insn[] }
export interface NamedAddr { addr: Hex; name: string | null }
export interface Func {
  addr: Hex; name: string; size: number; thunk: string | null; comment: string | null;
  prov: Suggestion | null; vars: VarSuggestion[];
  blocks: Block[]; callers: NamedAddr[]; callees: NamedAddr[];
}
export interface Import { name: string; library: string; slot: Hex; stub: Hex | null; thunk: Hex | null }
export interface Symbols { imports: Import[]; exports: { name: string; addr: Hex }[]; symbols: { name: string; addr: Hex; size: number; kind: string }[] }
export interface StringEntry { addr: Hex; enc: string; value: string; section: string; xrefs: number }
export interface Xref { from: Hex; kind: "call" | "jump" | "data"; func: Hex | null; func_name: string | null; text: string | null }
export interface Xrefs { addr: Hex; name: string | null; xrefs: Xref[] }
export interface HexDump { addr: Hex; section: string; sec_start: Hex; sec_end: Hex; bytes: string; func: Hex | null; name: string | null; string: string | null }
export interface Resolved { addr: Hex; func: Hex | null; mapped: boolean }
export interface CallGraph { root: Hex; nodes: { addr: Hex; name: string }[]; edges: [Hex, Hex][] }
export interface RawOptions { arch?: string; base?: string; big_endian?: boolean }

export interface Decompiled {
  addr: string;
  name: string;
  /** pseudo-C */
  c: string;
  /** number of `goto` the structuring could not avoid */
  gotos: number;
  /** identifiers in `c` that are functions of the binary -> address */
  links: Record<string, string>;
  /** names given to the functions / data the output mentions (user names, or provisional AI names) */
  names: Record<string, { addr: string; name: string; prov: boolean }>;
  /** variables that lived in a stack slot: C name -> slot, and the name given to it, if any */
  vars: Record<string, { slot: string; name?: string; prov?: boolean; reason?: string }>;
  /** type spelling in force: auto, fixed, or a data model name; and what auto detects */
  types: string;
  detected: string;
  /** language profile: the choice (auto or an id), the one in force, what detection finds, the options */
  lang: string;
  lang_used: string;
  lang_detected: { id: string; score: number };
  langs: { id: string; name: string }[];
  /** per line of `c`: the machine address it was made from (null: none) */
  lines: (string | null)[];
}
