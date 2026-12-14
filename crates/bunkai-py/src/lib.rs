//! The Python front end of the shared analysis (ADR-0028, ADR-0029): parses
//! Python sources with tree-sitter (ADR-0030) and lowers them to the analysis
//! IR of `bunkai-flow`.

mod lower;

use bunkai_flow::{Span, Unit};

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
