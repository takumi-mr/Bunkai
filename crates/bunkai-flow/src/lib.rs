//! Language-independent program analysis: an analysis IR, control-flow graphs
//! with dominators and loops, and a worklist data-flow framework (ADR-0028).

pub mod callgraph;
pub mod cfg;
pub mod contents;
pub mod dataflow;
pub mod ir;
pub mod packages;
mod schedule;
pub mod scope;
mod sparse;
pub mod summary;
pub mod taint;

pub use callgraph::{CallGraph, CallSite, Edge, Target};
pub use cfg::{Cfg, Dominators, Loop, Loops, PostDom, PostDominators};
pub use contents::{Contents, END, START};
pub use dataflow::{Analysis, Direction, Liveness, LivenessExcept, Solution, solve};
pub use ir::*;
pub use packages::{Declared, Packages, Range, Verdict, Version};
pub use scope::{LexicalScopes, PythonScopes, ScopeRules};
pub use summary::{
    ANYWHERE, ArgPos, CallFlow, CallShape, Effect, EffectFrom, FunctionFlows, Label, Labels,
    NoPolicy, Policy, ProgramFlows, Summary, analyze, analyze_with_policy,
};
pub use taint::{Catalog, RuleInfo, Severity, TaintFinding, scan};
