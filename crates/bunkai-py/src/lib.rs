//! The Python front end of the shared analysis (ADR-0028, ADR-0029): parses
//! Python sources with tree-sitter (ADR-0030) and lowers them to the analysis
//! IR of `bunkai-flow`.

mod checks;
mod lower;
mod manifest;
mod resolve;
mod routes;
mod syntax;

pub use manifest::{is_manifest, read_manifest};
pub use syntax::{SyntaxFinding, SyntaxRule, scan_syntax, syntax_rules};

use bunkai_flow::{CallGraph, Catalog, Packages, ProgramFlows, Span, TaintFinding, Unit};
use std::sync::{Arc, OnceLock};

/// The deepest syntax tree that is looked at. The front end walks the tree by recursion, so
/// a source that nests deeper (nobody writes one by hand) is skipped: it must not end the
/// process.
pub const MAX_DEPTH: usize = 2000;

/// Whether the tree is no deeper than [`MAX_DEPTH`], found without recursion.
fn is_walkable(tree: &tree_sitter::Tree) -> bool {
    let mut c = tree.walk();
    loop {
        if c.goto_first_child() {
            if c.depth() as usize > MAX_DEPTH {
                return false;
            }
            continue;
        }
        while !c.goto_next_sibling() {
            if !c.goto_parent() {
                return true;
            }
        }
    }
}

/// One Python source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub path: String,
    pub text: String,
}

/// Keep file indices stable, including files the parser skipped.
pub struct Parsed {
    files: Arc<[Source]>,
    trees: Vec<Option<tree_sitter::Tree>>,
}

fn parse_files(files: &[Source]) -> impl Iterator<Item = Option<tree_sitter::Tree>> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .expect("the bundled Python grammar matches the tree-sitter version");
    files.iter().map(move |src| parser.parse(&src.text, None))
}

impl Parsed {
    pub fn new(files: Arc<[Source]>) -> Self {
        let trees = parse_files(&files).collect();
        Self { files, trees }
    }

    /// Only expose roots that are safe to walk recursively.
    pub fn root(&self, index: usize) -> Option<tree_sitter::Node<'_>> {
        self.trees
            .get(index)?
            .as_ref()
            .filter(|t| is_walkable(t))
            .map(|t| t.root_node())
    }

    pub fn lower(&self) -> Lowered {
        lower::lower(&self.files, self.trees.iter().cloned())
    }

    pub fn scan_syntax(&self, only: &[&str]) -> Vec<SyntaxFinding> {
        syntax::scan(&self.files, self.trees.iter().cloned(), only)
    }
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
    /// Parts of the sources that did not parse, and whole files that nest deeper than
    /// [`MAX_DEPTH`]. They are skipped.
    pub syntax_errors: Vec<Span>,
    pub unsupported: Vec<Unsupported>,
}

/// Lowers the files into one unit. Every file is a module with a function
/// named `<module>` holding its top-level code; every `def`, class body and
/// `lambda` is a function of its own.
pub fn lower(files: &[Source]) -> Lowered {
    lower::lower(files, parse_files(files))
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

/// The catalog of sources, sinks and sanitizers of Python (`catalog/python.txt`).
pub fn python_catalog() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        Catalog::parse(include_str!("../catalog/python.txt"))
            .expect("the bundled Python catalog is well formed")
    })
}

/// Scans a lowered unit: the data flow of every function with the catalog as
/// its policy (so that sanitizers and argument conditions apply), then the
/// calls where a source's value reaches a sink, and the calls the catalog
/// flags by themselves. The most likely findings come first. Nothing is known
/// about the versions of the packages.
pub fn scan(lowered: &Lowered) -> Vec<TaintFinding> {
    scan_with_packages(lowered, &Packages::default())
}

/// Like [`scan`], for a program that declares these packages (see
/// [`read_manifest`]): the entries of the catalog for some versions of a
/// package follow the declared ones, and the packages select the sources.
pub fn scan_with_packages(lowered: &Lowered, packages: &Packages) -> Vec<TaintFinding> {
    let mut packages = packages.clone();
    // an import shows that a package is used when the manifests forget it
    for origin in lowered
        .unit
        .symbols
        .iter()
        .filter_map(|s| s.origin.as_ref())
    {
        if let Some(module) = origin.split('.').next().filter(|m| !m.is_empty()) {
            packages.import(module);
        }
    }
    let catalog = python_catalog().for_packages(&packages);
    scan_with(lowered, &catalog, MIN_CONFIDENCE)
}

/// Like [`scan`], with another catalog, used as it is, and the lowest confidence an edge of
/// the call graph may have.
pub fn scan_with(lowered: &Lowered, catalog: &Catalog, min_confidence: f32) -> Vec<TaintFinding> {
    let graph = call_graph(lowered).with_min_confidence(min_confidence);
    let flows = bunkai_flow::analyze_with_policy(&lowered.unit, &graph, catalog);
    let mut found = bunkai_flow::scan(&lowered.unit, &flows, catalog);
    found.sort_by(|a, b| {
        b.confidence
            .total_cmp(&a.confidence)
            .then(b.severity.cmp(&a.severity))
            .then(
                a.span
                    .map(|s| (s.file, s.line))
                    .cmp(&b.span.map(|s| (s.file, s.line))),
            )
    });
    found
}
