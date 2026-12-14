//! Language-independent program analysis: an analysis IR, control-flow graphs
//! with dominators and loops, and a worklist data-flow framework (ADR-0028).

pub mod cfg;
pub mod dataflow;
pub mod ir;
pub mod scope;

pub use cfg::{Cfg, Dominators, Loop, Loops, PostDom, PostDominators};
pub use dataflow::{Analysis, Direction, Liveness, Solution, solve};
pub use ir::*;
pub use scope::{LexicalScopes, PythonScopes, ScopeRules};
