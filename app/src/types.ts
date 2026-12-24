// Short names for the schemas of the API (generated into schema.d.ts by `task api`).
import type { components } from "./schema";

type Schemas = components["schemas"];

export type Hex = string; // addresses travel as "0x..." strings (64-bit safe)

export type Section = Schemas["Section"];
export type PipelineNode = Schemas["PipelineNode"];
export type PipelineState = Schemas["PipelineState"];
export type Info = Schemas["Info"];
/** a provisional (AI-proposed) name */
export type Suggestion = Schemas["Suggestion"];
export type VarSuggestion = Schemas["VarSuggestion"];
export type Suggestions = Schemas["Suggestions"];
export type FuncSummary = Schemas["FuncSummary"];
export type Insn = Schemas["Insn"];
export type Block = Schemas["Block"];
export type NamedAddr = Schemas["NamedAddr"];
export type Func = Schemas["Func"];
export type Import = Schemas["Import"];
export type Symbols = Schemas["Symbols"];
export type StringEntry = Schemas["StringEntry"];
export type Xref = Schemas["Xref"];
export type Xrefs = Schemas["Xrefs"];
export type HexDump = Schemas["HexDump"];
export type Resolved = Schemas["Resolved"];
export type CallGraph = Schemas["CallGraph"];
export type Workspace = Schemas["Workspace"];
export type Settings = Schemas["Settings"];
export type PackageInfo = Schemas["PackageInfo"];
export type PackageComponent = Schemas["PackageComponent"];
export type RawOptions = Schemas["RawOptions"];
export type SourceTree = Schemas["SourceTree"];
export type SourceText = Schemas["SourceText"];
export type VulnReport = Schemas["VulnReport"];
export type VulnFinding = Schemas["VulnFinding"];
export type VulnSeverity = Schemas["VulnSeverity"];
export type Decompiled = Schemas["Decompiled"];
export type StructRef = Schemas["StructRef"];
export type FieldRef = Schemas["FieldRef"];
export type StructChange = Omit<Schemas["StructRequest"], "addr">;
