//! The Python front end of the shared analysis (ADR-0028, ADR-0029): parses
//! Python sources with tree-sitter (ADR-0030) and lowers them to the analysis
//! IR of `bunkai-flow`.

mod lower;
mod resolve;

use bunkai_flow::{CallGraph, ProgramFlows, Span, Unit};

/// One Python source file.
#[derive(Debug, Clone)]
pub struct Source {
    pub path: String,
    pub text: String,
}

/// A construct the front end does not lower. Its value is treated as
/// unknown, and the rest of the function is still lowered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsupported {
    /// The tree-sitter node kind.
    pub kind: String,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Lowered {
    pub unit: Unit,
    /// Parts of the sources that did not parse. They are skipped.
    pub syntax_errors: Vec<Span>,
    pub unsupported: Vec<Unsupported>,
}

/// Lowers the files into one unit. Every file is a module with a function
/// named `<module>` holding its top-level code; every `def`, class body and
/// `lambda` is a function of its own.
pub fn lower(files: &[Source]) -> Lowered {
    lower::lower(files)
}

/// Resolves the calls of the unit: names imported from other files of the
/// tree, and methods through the class hierarchy. A call it cannot resolve
/// has no edge; the analysis then treats it as a call to a function outside
/// the unit.
pub fn call_graph(lowered: &Lowered) -> CallGraph {
    resolve::call_graph(&lowered.unit)
}

/// The call graph, and what every function does with its arguments and what
/// reaches every call (see `bunkai_flow::analyze`).
///
/// Calls matched by method name alone (confidence below
/// [`MIN_CONFIDENCE`]) are left out of the analysis; the returned graph still
/// has them.
pub fn analyze(lowered: &Lowered) -> (CallGraph, ProgramFlows) {
    analyze_with(lowered, MIN_CONFIDENCE)
}

/// The confidence an edge needs to take part in [`analyze`].
pub const MIN_CONFIDENCE: f32 = 0.5;

/// Like [`analyze`], with the lowest confidence an edge may have.
pub fn analyze_with(lowered: &Lowered, min_confidence: f32) -> (CallGraph, ProgramFlows) {
    let graph = call_graph(lowered);
    let flows = bunkai_flow::analyze(&lowered.unit, &graph.with_min_confidence(min_confidence));
    (graph, flows)
}
