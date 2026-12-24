//! Lowering of the tree-sitter syntax tree of Python to the analysis IR.
//!
//! Approximations, all on the side of keeping the data flow:
//! - `and` / `or` do not short-circuit: both operands are evaluated.
//! - `return`, `break` and `continue` inside a `try` with a `finally` jump
//!   directly to their target, without passing through the `finally` block.
//! - `with` does not model `__exit__` swallowing an exception.
//! - A comprehension is evaluated once, inline, as straight-line code.

use crate::{Lowered, Source, Unsupported};
use bunkai_flow::{
    Base, BlockId, Callee, Const, Function, Operand, Place, PythonScopes, Rvalue, ScopeId,
    ScopeKind, Span, Stmt, StmtKind, SymbolKind, Terminator, Unit, VarId,
};
use std::collections::VecDeque;
use tree_sitter::{Node, Parser};

pub fn lower(files: &[Source]) -> Lowered {
    let mut unit = Unit::default();
    let builtins = unit.add_scope(ScopeKind::Module, None, "<builtins>");
    let mut syntax_errors = Vec::new();
    let mut unsupported = Vec::new();
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .expect("the bundled Python grammar matches the tree-sitter version");
    for src in files {
        let file = unit.add_file(&src.path);
        let Some(tree) = parser.parse(&src.text, None) else {
            continue;
        };
        let root = tree.root_node();
        if !crate::is_walkable(&tree) {
            syntax_errors.push(span_of(file, root));
            continue;
        }
        collect_errors(root, file, &mut syntax_errors);
        let module = unit.add_scope(ScopeKind::Module, None, module_name(&src.path));
        let mut l = Lowerer {
            unit: &mut unit,
            src: &src.text,
            file,
            builtins,
            module,
            unsupported: &mut unsupported,
            pending: VecDeque::new(),
            st: State::placeholder(),
        };
        l.run(root);
    }
    crate::routes::drop_unused(&mut unit);
    Lowered {
        unit,
        syntax_errors,
        unsupported,
    }
}

fn module_name(path: &str) -> String {
    let p = path.replace('\\', "/");
    let mut parts: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
    let file = parts.pop().unwrap_or("");
    let stem = file.strip_suffix(".py").unwrap_or(file);
    if stem == "__init__" {
        parts.pop().unwrap_or(stem).to_string()
    } else {
        stem.to_string()
    }
}

fn span_of(file: u32, n: Node) -> Span {
    let (s, e) = (n.start_position(), n.end_position());
    Span {
        file,
        line: s.row as u32 + 1,
        col: s.column as u32 + 1,
        end_line: e.row as u32 + 1,
        end_col: e.column as u32 + 1,
    }
}

fn collect_errors(n: Node, file: u32, out: &mut Vec<Span>) {
    if n.is_error() || n.is_missing() {
        out.push(span_of(file, n));
        return;
    }
    if n.has_error() {
        let mut c = n.walk();
        for ch in n.children(&mut c) {
            collect_errors(ch, file, out);
        }
    }
}

/// The named children of a node, without comments.
fn kids(n: Node) -> Vec<Node> {
    let mut c = n.walk();
    n.named_children(&mut c)
        .filter(|k| !matches!(k.kind(), "comment" | "line_continuation"))
        .collect()
}

fn field<'t>(n: Node<'t>, name: &str) -> Option<Node<'t>> {
    n.child_by_field_name(name)
}

fn fields<'t>(n: Node<'t>, name: &str) -> Vec<Node<'t>> {
    let mut c = n.walk();
    n.children_by_field_name(name, &mut c).collect()
}

fn kind_of(n: Node, kind: &str) -> bool {
    n.kind() == kind
}

struct State {
    f: Function,
    cur: BlockId,
    scope: ScopeId,
    handler: Option<BlockId>,
    /// (the target of `break`, the target of `continue`)
    loops: Vec<(BlockId, BlockId)>,
}

impl State {
    fn placeholder() -> Self {
        State {
            f: Function::new("", ScopeId(0)),
            cur: Function::ENTRY,
            scope: ScopeId(0),
            handler: None,
            loops: Vec::new(),
        }
    }
}

enum Pending<'t> {
    Def {
        node: Node<'t>,
        parent: ScopeId,
    },
    Class {
        node: Node<'t>,
        parent: ScopeId,
    },
    Lambda {
        node: Node<'t>,
        parent: ScopeId,
        symbol: VarId,
    },
}

enum Bind {
    Name(String, SymbolKind),
    Import(String, String),
    Global(String),
    Nonlocal(String),
}

enum Body<'t> {
    Stmts(Node<'t>),
    Expr(Node<'t>),
}

struct Lowerer<'u, 't> {
    unit: &'u mut Unit,
    src: &'t str,
    file: u32,
    builtins: ScopeId,
    module: ScopeId,
    unsupported: &'u mut Vec<Unsupported>,
    pending: VecDeque<Pending<'t>>,
    st: State,
}

impl<'u, 't> Lowerer<'u, 't> {
    fn run(&mut self, root: Node<'t>) {
        let module = self.module;
        self.lower_function(
            module,
            "<module>".into(),
            Some(span_of(self.file, root)),
            None,
            Vec::new(),
            Body::Stmts(root),
        );
        while let Some(p) = self.pending.pop_front() {
            match p {
                Pending::Def { node, parent } => self.lower_def(node, parent),
                Pending::Class { node, parent } => self.lower_class(node, parent),
                Pending::Lambda {
                    node,
                    parent,
                    symbol,
                } => self.lower_lambda(node, parent, symbol),
            }
        }
    }

    // ---- text, spans, blocks ----

    fn text(&self, n: Node<'t>) -> &'t str {
        &self.src[n.byte_range()]
    }

    fn span(&self, n: Node<'t>) -> Span {
        span_of(self.file, n)
    }

    fn unsupported(&mut self, n: Node<'t>) {
        let span = self.span(n);
        self.unsupported.push(Unsupported {
            kind: n.kind().to_string(),
            span,
        });
    }

    fn emit(&mut self, kind: StmtKind, n: Node<'t>) {
        let stmt = Stmt::new(kind).at(self.span(n));
        self.st.f.block_mut(self.st.cur).stmts.push(stmt);
    }

    fn temp(&mut self) -> VarId {
        let n = self.unit.symbols.len();
        self.unit
            .add_symbol(self.st.scope, format!("${n}"), SymbolKind::Temp)
    }

    fn new_block(&mut self) -> BlockId {
        let b = self.st.f.add_block();
        self.st.f.block_mut(b).handler = self.st.handler;
        b
    }

    fn set_term(&mut self, t: Terminator) {
        self.st.f.block_mut(self.st.cur).term = t;
    }

    /// Ends the current block and continues in a fresh one, which nothing
    /// reaches unless a later jump targets it (the code after a `return`).
    fn seal(&mut self, t: Terminator) {
        self.set_term(t);
        self.st.cur = self.new_block();
    }

    fn assign(&mut self, dst: VarId, value: Rvalue, n: Node<'t>) {
        self.emit(StmtKind::Assign { dst, value }, n);
    }

    /// Evaluates `value` into a fresh temporary.
    fn value(&mut self, value: Rvalue, n: Node<'t>) -> Operand {
        let t = self.temp();
        self.assign(t, value, n);
        Operand::Var(t)
    }

    // ---- scopes and names ----

    fn builtin(&mut self, name: &str) -> VarId {
        if let Some(v) = self.unit.declared(self.builtins, name) {
            return v;
        }
        let v = self
            .unit
            .add_symbol(self.builtins, name, SymbolKind::Import);
        self.unit.set_origin(v, name);
        v
    }

    fn lookup(&mut self, name: &str) -> VarId {
        match self.unit.resolve(&PythonScopes, self.st.scope, name) {
            Some(v) => v,
            None => self.builtin(name),
        }
    }

    fn module_symbol(&mut self, name: &str) -> VarId {
        match self.unit.declared(self.module, name) {
            Some(v) => v,
            None => self.unit.add_symbol(self.module, name, SymbolKind::Local),
        }
    }

    /// The symbol an assignment to `name` writes.
    fn target_symbol(&mut self, name: &str) -> VarId {
        match self.unit.declared(self.st.scope, name) {
            Some(v) => match self.unit.symbol(v).kind {
                SymbolKind::Global => self.module_symbol(name),
                SymbolKind::Nonlocal => self
                    .unit
                    .resolve(&PythonScopes, self.st.scope, name)
                    .unwrap_or(v),
                _ => v,
            },
            None => self.unit.add_symbol(self.st.scope, name, SymbolKind::Local),
        }
    }

    fn assign_name(&mut self, name: &str, value: Operand, n: Node<'t>) {
        let dst = self.target_symbol(name);
        self.assign(dst, Rvalue::Use(value), n);
    }

    /// The qualified name an expression stands for when it is an imported or
    /// built-in entity, or an attribute chain on one.
    fn dotted(&mut self, n: Node<'t>) -> Option<String> {
        match n.kind() {
            "identifier" => {
                let v = self.lookup(self.text(n));
                self.unit.symbol(v).origin.clone()
            }
            "attribute" => {
                let base = self.dotted(field(n, "object")?)?;
                Some(format!("{base}.{}", self.text(field(n, "attribute")?)))
            }
            _ => None,
        }
    }

    // ---- bindings of a scope ----

    fn collect_targets(&self, n: Node<'t>, out: &mut Vec<Bind>) {
        match n.kind() {
            "identifier" => out.push(Bind::Name(self.text(n).into(), SymbolKind::Local)),
            "pattern_list"
            | "tuple_pattern"
            | "list_pattern"
            | "tuple"
            | "list"
            | "parenthesized_pattern"
            | "parenthesized_expression"
            | "list_splat_pattern"
            | "list_splat"
            | "as_pattern_target" => {
                for k in kids(n) {
                    self.collect_targets(k, out);
                }
            }
            _ => {}
        }
    }

    fn collect_bindings(&self, n: Node<'t>, out: &mut Vec<Bind>) {
        match n.kind() {
            "function_definition" => {
                if let Some(name) = field(n, "name") {
                    out.push(Bind::Name(self.text(name).into(), SymbolKind::Function));
                }
                return;
            }
            "class_definition" => {
                if let Some(name) = field(n, "name") {
                    out.push(Bind::Name(self.text(name).into(), SymbolKind::Class));
                }
                return;
            }
            "lambda"
            | "list_comprehension"
            | "set_comprehension"
            | "dictionary_comprehension"
            | "generator_expression" => return,
            "assignment" | "augmented_assignment" | "for_statement" => {
                if let Some(left) = field(n, "left") {
                    self.collect_targets(left, out);
                }
            }
            "named_expression" => {
                if let Some(name) = field(n, "name") {
                    self.collect_targets(name, out);
                }
            }
            "as_pattern" => {
                if let Some(alias) = field(n, "alias") {
                    self.collect_targets(alias, out);
                }
            }
            "case_pattern" => {
                // a lone name in a pattern captures the subject
                for k in kids(n) {
                    if k.kind() == "dotted_name" && k.named_child_count() == 1 {
                        out.push(Bind::Name(self.text(k).into(), SymbolKind::Local));
                    }
                }
            }
            "global_statement" => {
                out.extend(
                    kids(n)
                        .into_iter()
                        .map(|k| Bind::Global(self.text(k).into())),
                );
            }
            "nonlocal_statement" => {
                out.extend(
                    kids(n)
                        .into_iter()
                        .map(|k| Bind::Nonlocal(self.text(k).into())),
                );
            }
            "import_statement" => {
                for k in fields(n, "name") {
                    if k.kind() == "aliased_import" {
                        let (Some(name), Some(alias)) = (field(k, "name"), field(k, "alias"))
                        else {
                            continue;
                        };
                        out.push(Bind::Import(
                            self.text(alias).into(),
                            self.text(name).into(),
                        ));
                    } else {
                        // `import a.b` binds `a`
                        let full = self.text(k);
                        let top = full.split('.').next().unwrap_or(full);
                        out.push(Bind::Import(top.into(), top.into()));
                    }
                }
            }
            "import_from_statement" => {
                let module = field(n, "module_name")
                    .map(|m| self.text(m).to_string())
                    .unwrap_or_default();
                for k in fields(n, "name") {
                    let (name, bound) = if k.kind() == "aliased_import" {
                        let (Some(name), Some(alias)) = (field(k, "name"), field(k, "alias"))
                        else {
                            continue;
                        };
                        (self.text(name), self.text(alias))
                    } else {
                        (self.text(k), self.text(k))
                    };
                    let origin = if module.ends_with('.') {
                        format!("{module}{name}")
                    } else {
                        format!("{module}.{name}")
                    };
                    out.push(Bind::Import(bound.into(), origin));
                }
            }
            _ => {}
        }
        for k in kids(n) {
            self.collect_bindings(k, out);
        }
    }

    fn declare_bindings(&mut self, scope: ScopeId, root: Node<'t>) {
        let mut binds = Vec::new();
        self.collect_bindings(root, &mut binds);
        for b in &binds {
            match b {
                Bind::Global(name) if self.unit.declared(scope, name).is_none() => {
                    self.unit
                        .add_symbol(scope, name.as_str(), SymbolKind::Global);
                }
                Bind::Nonlocal(name) if self.unit.declared(scope, name).is_none() => {
                    self.unit
                        .add_symbol(scope, name.as_str(), SymbolKind::Nonlocal);
                }
                _ => {}
            }
        }
        for b in binds {
            match b {
                Bind::Name(name, kind) => {
                    if self.unit.declared(scope, &name).is_none() {
                        self.unit.add_symbol(scope, name, kind);
                    }
                }
                Bind::Import(name, origin) => {
                    let v = match self.unit.declared(scope, &name) {
                        Some(v) => v,
                        None => self.unit.add_symbol(scope, name, SymbolKind::Import),
                    };
                    self.unit.set_origin(v, origin);
                }
                Bind::Global(_) | Bind::Nonlocal(_) => {}
            }
        }
    }

    // ---- functions ----

    fn param_name(&self, n: Node<'t>) -> Option<&'t str> {
        match n.kind() {
            "identifier" => Some(self.text(n)),
            "default_parameter" | "typed_default_parameter" => {
                field(n, "name").map(|x| self.text(x))
            }
            "typed_parameter" | "list_splat_pattern" | "dictionary_splat_pattern" => {
                kids(n).into_iter().find_map(|k| self.param_name(k))
            }
            _ => None,
        }
    }

    fn lower_function(
        &mut self,
        scope: ScopeId,
        name: String,
        span: Option<Span>,
        symbol: Option<VarId>,
        params: Vec<&'t str>,
        body: Body<'t>,
    ) {
        let param_ids: Vec<VarId> = params
            .into_iter()
            .map(|p| self.unit.add_symbol(scope, p, SymbolKind::Param))
            .collect();
        let root = match &body {
            Body::Stmts(n) | Body::Expr(n) => *n,
        };
        self.declare_bindings(scope, root);
        let mut f = Function::new(name, scope);
        f.params = param_ids;
        f.span = span;
        f.symbol = symbol;
        self.st = State {
            f,
            cur: Function::ENTRY,
            scope,
            handler: None,
            loops: Vec::new(),
        };
        match body {
            Body::Stmts(n) => self.block(n),
            Body::Expr(n) => {
                let v = self.expr(n);
                self.set_term(Terminator::Return(Some(v)));
                self.st.cur = self.new_block();
            }
        }
        self.set_term(Terminator::Return(None));
        let st = std::mem::replace(&mut self.st, State::placeholder());
        self.unit.add_function(st.f);
    }

    fn lower_def(&mut self, node: Node<'t>, parent: ScopeId) {
        let Some(name_node) = field(node, "name") else {
            return;
        };
        let name = self.text(name_node);
        let scope = self.unit.add_scope(ScopeKind::Function, Some(parent), name);
        let params = field(node, "parameters")
            .map(|p| {
                kids(p)
                    .into_iter()
                    .filter_map(|k| self.param_name(k))
                    .collect()
            })
            .unwrap_or_default();
        let symbol = self.unit.declared(parent, name);
        let Some(body) = field(node, "body") else {
            return;
        };
        self.lower_function(
            scope,
            name.into(),
            Some(self.span(node)),
            symbol,
            params,
            Body::Stmts(body),
        );
        // what the framework passes to a view
        let inputs: Vec<(VarId, String)> = crate::routes::inputs(node, self.src)
            .into_iter()
            .filter_map(|(p, origin)| Some((self.unit.declared(scope, &p)?, origin)))
            .collect();
        if let Some(f) = self.unit.functions.last_mut() {
            f.inputs = inputs;
        }
    }

    fn lower_class(&mut self, node: Node<'t>, parent: ScopeId) {
        let Some(name_node) = field(node, "name") else {
            return;
        };
        let name = self.text(name_node);
        let scope = self.unit.add_scope(ScopeKind::Class, Some(parent), name);
        let symbol = self.unit.declared(parent, name);
        let Some(body) = field(node, "body") else {
            return;
        };
        let bases = self.bases(node, parent);
        self.lower_function(
            scope,
            name.into(),
            Some(self.span(node)),
            symbol,
            Vec::new(),
            Body::Stmts(body),
        );
        // the class is the function just added: nested definitions wait in
        // the queue
        if let Some(f) = self.unit.functions.last_mut() {
            f.bases = bases;
        }
    }

    /// The base classes of a class definition, named in the scope it is
    /// defined in. Keyword arguments (`metaclass=`) are not bases.
    fn bases(&mut self, node: Node<'t>, parent: ScopeId) -> Vec<Base> {
        let Some(list) = field(node, "superclasses") else {
            return Vec::new();
        };
        self.st.scope = parent;
        let mut out = Vec::new();
        for k in kids(list) {
            match k.kind() {
                "keyword_argument" => {}
                "identifier" => {
                    let v = self.lookup(self.text(k));
                    out.push(match self.unit.symbol(v).origin.clone() {
                        Some(q) => Base::Qualified(q),
                        None => Base::Symbol(v),
                    });
                }
                "attribute" => out.push(match self.dotted(k) {
                    Some(q) => Base::Qualified(q),
                    None => Base::Unknown,
                }),
                _ => out.push(Base::Unknown),
            }
        }
        out
    }

    fn lower_lambda(&mut self, node: Node<'t>, parent: ScopeId, symbol: VarId) {
        let scope = self
            .unit
            .add_scope(ScopeKind::Function, Some(parent), "<lambda>");
        let params = field(node, "parameters")
            .map(|p| {
                kids(p)
                    .into_iter()
                    .filter_map(|k| self.param_name(k))
                    .collect()
            })
            .unwrap_or_default();
        let Some(body) = field(node, "body") else {
            return;
        };
        self.lower_function(
            scope,
            "<lambda>".into(),
            Some(self.span(node)),
            Some(symbol),
            params,
            Body::Expr(body),
        );
    }

    // ---- statements ----

    fn block(&mut self, n: Node<'t>) {
        for k in kids(n) {
            self.stmt(k);
        }
    }

    fn stmt(&mut self, n: Node<'t>) {
        match n.kind() {
            "expression_statement" => {
                for k in kids(n) {
                    self.simple(k);
                    if k.kind() == "call"
                        && let Some(f) = field(k, "function")
                        && let Some(name) = self.dotted(f)
                        && crate::checks::NO_RETURN.contains(&name.as_str())
                    {
                        self.seal(Terminator::Raise(None));
                    }
                }
            }
            "return_statement" => {
                let v = kids(n).first().map(|k| self.expr(*k));
                self.seal(Terminator::Return(v));
            }
            "raise_statement" => {
                let mut first = None;
                for k in kids(n) {
                    let v = self.expr(k);
                    first.get_or_insert(v);
                }
                self.seal(Terminator::Raise(first));
            }
            "assert_statement" => {
                let parts = kids(n);
                let cond = parts.first().map(|k| self.expr(*k));
                let ok = self.new_block();
                let fail = self.new_block();
                if let Some(c) = cond {
                    self.set_term(Terminator::Branch {
                        cond: c,
                        then: ok,
                        otherwise: fail,
                    });
                } else {
                    self.set_term(Terminator::Goto(ok));
                }
                self.st.cur = fail;
                for k in parts.iter().skip(1) {
                    self.expr(*k);
                }
                self.set_term(Terminator::Raise(None));
                self.st.cur = ok;
            }
            "if_statement" => self.if_stmt(n),
            "while_statement" => self.while_stmt(n),
            "for_statement" => self.for_stmt(n),
            "try_statement" => self.try_stmt(n),
            "with_statement" => self.with_stmt(n),
            "match_statement" => self.match_stmt(n),
            "break_statement" => {
                if let Some(&(brk, _)) = self.st.loops.last() {
                    self.seal(Terminator::Goto(brk));
                }
            }
            "continue_statement" => {
                if let Some(&(_, cont)) = self.st.loops.last() {
                    self.seal(Terminator::Goto(cont));
                }
            }
            "function_definition" => self.pending.push_back(Pending::Def {
                node: n,
                parent: self.st.scope,
            }),
            "class_definition" => self.pending.push_back(Pending::Class {
                node: n,
                parent: self.st.scope,
            }),
            "decorated_definition" => {
                for k in kids(n) {
                    match k.kind() {
                        "decorator" => {
                            for e in kids(k) {
                                self.expr(e);
                            }
                        }
                        _ => self.stmt(k),
                    }
                }
            }
            "pass_statement"
            | "global_statement"
            | "nonlocal_statement"
            | "import_statement"
            | "import_from_statement"
            | "future_import_statement"
            | "delete_statement"
            | "type_alias_statement"
            | "comment"
            | "ERROR" => {}
            "assignment" | "augmented_assignment" => self.simple(n),
            _ => self.unsupported(n),
        }
    }

    /// An expression statement's content: an assignment or an expression.
    fn simple(&mut self, n: Node<'t>) {
        match n.kind() {
            "assignment" => {
                self.assignment(n);
            }
            "augmented_assignment" => self.augmented(n),
            _ => {
                self.expr(n);
            }
        }
    }

    fn assignment(&mut self, n: Node<'t>) -> Operand {
        let v = match field(n, "right") {
            Some(r) if r.kind() == "assignment" => self.assignment(r),
            Some(r) => self.expr(r),
            None => Operand::Const(Const::None),
        };
        if let Some(left) = field(n, "left") {
            self.assign_to(left, v.clone());
        }
        v
    }

    fn augmented(&mut self, n: Node<'t>) {
        let (Some(left), Some(right)) = (field(n, "left"), field(n, "right")) else {
            return;
        };
        let op = field(n, "operator")
            .map(|o| self.text(o).trim_end_matches('=').to_string())
            .unwrap_or_default();
        let a = self.expr(left);
        let b = self.expr(right);
        let v = self.value(Rvalue::Binary { op, a, b }, n);
        self.assign_to(left, v);
    }

    fn assign_to(&mut self, target: Node<'t>, value: Operand) {
        match target.kind() {
            "identifier" => self.assign_name(self.text(target), value, target),
            "attribute" => {
                let (Some(obj), Some(attr)) = (field(target, "object"), field(target, "attribute"))
                else {
                    return;
                };
                let base = self.expr(obj);
                let name = self.text(attr).to_string();
                self.emit(
                    StmtKind::Store {
                        place: Place::Field { base, name },
                        value,
                    },
                    target,
                );
            }
            "subscript" => {
                let Some(v) = field(target, "value") else {
                    return;
                };
                let base = self.expr(v);
                let index = match field(target, "subscript") {
                    Some(i) => self.expr(i),
                    None => Operand::Const(Const::None),
                };
                self.emit(
                    StmtKind::Store {
                        place: Place::Index { base, index },
                        value,
                    },
                    target,
                );
            }
            "pattern_list"
            | "tuple_pattern"
            | "list_pattern"
            | "tuple"
            | "list"
            | "parenthesized_pattern"
            | "parenthesized_expression" => {
                for (i, k) in kids(target).into_iter().enumerate() {
                    if matches!(k.kind(), "list_splat_pattern" | "list_splat") {
                        if let Some(inner) = kids(k).first() {
                            self.assign_to(*inner, value.clone());
                        }
                        continue;
                    }
                    let item = self.value(
                        Rvalue::Index {
                            base: value.clone(),
                            index: Operand::Const(Const::Int(i as i64)),
                        },
                        k,
                    );
                    self.assign_to(k, item);
                }
            }
            "list_splat_pattern" | "as_pattern_target" => {
                if let Some(inner) = kids(target).first() {
                    self.assign_to(*inner, value);
                }
            }
            _ => self.unsupported(target),
        }
    }

    fn if_stmt(&mut self, n: Node<'t>) {
        let join = self.new_block();
        let alts = fields(n, "alternative");
        self.if_chain(field(n, "condition"), field(n, "consequence"), &alts, join);
        self.st.cur = join;
    }

    fn if_chain(
        &mut self,
        cond: Option<Node<'t>>,
        cons: Option<Node<'t>>,
        alts: &[Node<'t>],
        join: BlockId,
    ) {
        let c = match cond {
            Some(c) => self.expr(c),
            None => Operand::Const(Const::None),
        };
        let then = self.new_block();
        let other = self.new_block();
        self.set_term(Terminator::Branch {
            cond: c,
            then,
            otherwise: other,
        });
        self.st.cur = then;
        self.checked(cond, true);
        if let Some(b) = cons {
            self.block(b);
        }
        self.set_term(Terminator::Goto(join));
        self.st.cur = other;
        self.checked(cond, false);
        match alts.split_first() {
            Some((a, rest)) if a.kind() == "elif_clause" => {
                self.if_chain(field(*a, "condition"), field(*a, "consequence"), rest, join);
            }
            Some((a, _)) => {
                if let Some(b) = field(*a, "body") {
                    self.block(b);
                }
                self.set_term(Terminator::Goto(join));
            }
            None => self.set_term(Terminator::Goto(join)),
        }
    }

    /// Marks the variables of this function that a condition with this outcome has checked:
    /// `<checked>` is a sanitizer of the catalog.
    fn checked(&mut self, cond: Option<Node<'t>>, truth: bool) {
        let Some(cond) = cond else {
            return;
        };
        for name in crate::checks::checked(cond, truth, self.src) {
            if let Some(v) = self.unit.declared(self.st.scope, name) {
                let ok = self.construct("<checked>", vec![Operand::Var(v)], cond);
                self.assign(v, Rvalue::Use(ok), cond);
            }
        }
    }

    fn while_stmt(&mut self, n: Node<'t>) {
        let head = self.new_block();
        let body = self.new_block();
        let orelse = self.new_block();
        let exit = self.new_block();
        self.set_term(Terminator::Goto(head));
        self.st.cur = head;
        let c = match field(n, "condition") {
            Some(c) => self.expr(c),
            None => Operand::Const(Const::None),
        };
        self.set_term(Terminator::Branch {
            cond: c,
            then: body,
            otherwise: orelse,
        });
        self.st.cur = body;
        self.st.loops.push((exit, head));
        if let Some(b) = field(n, "body") {
            self.block(b);
        }
        self.st.loops.pop();
        self.set_term(Terminator::Goto(head));
        self.st.cur = orelse;
        if let Some(e) = field(n, "alternative").and_then(|a| field(a, "body")) {
            self.block(e);
        }
        self.set_term(Terminator::Goto(exit));
        self.st.cur = exit;
    }

    fn for_stmt(&mut self, n: Node<'t>) {
        let iter = match field(n, "right") {
            Some(r) => self.expr(r),
            None => Operand::Const(Const::None),
        };
        let head = self.new_block();
        let body = self.new_block();
        let orelse = self.new_block();
        let exit = self.new_block();
        self.set_term(Terminator::Goto(head));
        self.st.cur = head;
        self.set_term(Terminator::Switch {
            value: None,
            targets: vec![body, orelse],
        });
        self.st.cur = body;
        if let Some(left) = field(n, "left") {
            let item = self.value(
                Rvalue::Index {
                    base: iter,
                    index: Operand::Const(Const::None),
                },
                left,
            );
            self.assign_to(left, item);
        }
        self.st.loops.push((exit, head));
        if let Some(b) = field(n, "body") {
            self.block(b);
        }
        self.st.loops.pop();
        self.set_term(Terminator::Goto(head));
        self.st.cur = orelse;
        if let Some(e) = field(n, "alternative").and_then(|a| field(a, "body")) {
            self.block(e);
        }
        self.set_term(Terminator::Goto(exit));
        self.st.cur = exit;
    }

    fn with_stmt(&mut self, n: Node<'t>) {
        let mut items = Vec::new();
        for k in kids(n) {
            match k.kind() {
                "with_clause" => {
                    items.extend(kids(k).into_iter().filter(|i| kind_of(*i, "with_item")));
                }
                "with_item" => items.push(k),
                _ => {}
            }
        }
        for item in items {
            let Some(v) = field(item, "value") else {
                continue;
            };
            if v.kind() == "as_pattern" {
                let Some(inner) = kids(v).first().copied() else {
                    continue;
                };
                let val = self.expr(inner);
                if let Some(alias) = field(v, "alias") {
                    self.assign_to(alias, val);
                }
            } else {
                self.expr(v);
            }
        }
        if let Some(b) = field(n, "body") {
            self.block(b);
        }
    }

    fn match_stmt(&mut self, n: Node<'t>) {
        if let Some(s) = field(n, "subject") {
            self.expr(s);
        }
        let join = self.new_block();
        let cases: Vec<Node<'t>> = field(n, "body")
            .map(|b| {
                kids(b)
                    .into_iter()
                    .filter(|c| kind_of(*c, "case_clause"))
                    .collect()
            })
            .unwrap_or_default();
        let blocks: Vec<BlockId> = cases.iter().map(|_| self.new_block()).collect();
        let mut targets = blocks.clone();
        targets.push(join);
        self.set_term(Terminator::Switch {
            value: None,
            targets,
        });
        for (case, b) in cases.into_iter().zip(blocks) {
            self.st.cur = b;
            if let Some(body) = field(case, "consequence") {
                self.block(body);
            }
            self.set_term(Terminator::Goto(join));
        }
        self.st.cur = join;
    }

    fn try_stmt(&mut self, n: Node<'t>) {
        let outer = self.st.handler;
        let parts = kids(n);
        let clauses: Vec<Node<'t>> = parts
            .iter()
            .copied()
            .filter(|k| matches!(k.kind(), "except_clause" | "except_group_clause"))
            .collect();
        let orelse = parts.iter().copied().find(|k| kind_of(*k, "else_clause"));
        let finally = parts
            .iter()
            .copied()
            .find(|k| kind_of(*k, "finally_clause"));

        let join = self.new_block();
        let fin = finally.map(|_| self.new_block());
        // an exception raised in an `except` or `else` part goes to the
        // `finally` part, or out of the statement
        let after = fin.or(outer);
        self.st.handler = after;
        let dispatch = if clauses.is_empty() {
            None
        } else {
            Some(self.new_block())
        };
        let handler_blocks: Vec<BlockId> = clauses.iter().map(|_| self.new_block()).collect();
        let normal_exit = fin.unwrap_or(join);

        // the `try` body
        self.st.handler = dispatch.or(fin).or(outer);
        let body = self.new_block();
        self.set_term(Terminator::Goto(body));
        self.st.cur = body;
        if let Some(b) = field(n, "body") {
            self.block(b);
        }

        // the `else` part runs when the body did not raise
        self.st.handler = after;
        let else_block = self.new_block();
        self.set_term(Terminator::Goto(else_block));
        self.st.cur = else_block;
        if let Some(b) = orelse.and_then(|e| field(e, "body")) {
            self.block(b);
        }
        self.set_term(Terminator::Goto(normal_exit));

        // the `except` parts
        for (clause, hb) in clauses.iter().zip(&handler_blocks) {
            self.st.cur = *hb;
            let parts = kids(*clause);
            for p in &parts {
                if p.kind() == "as_pattern" {
                    if let Some(inner) = kids(*p).first() {
                        self.expr(*inner);
                    }
                    if let Some(alias) = field(*p, "alias") {
                        self.assign_to(alias, Operand::Const(Const::None));
                    }
                } else if p.kind() != "block" {
                    self.expr(*p);
                }
            }
            if let Some(b) = parts.iter().find(|p| kind_of(**p, "block")) {
                self.block(*b);
            }
            self.set_term(Terminator::Goto(normal_exit));
        }
        if let Some(d) = dispatch {
            // no clause matched: the exception goes on
            let unmatched = self.new_block();
            self.st.f.block_mut(unmatched).term = Terminator::Raise(None);
            let mut targets = handler_blocks.clone();
            targets.push(unmatched);
            self.st.f.block_mut(d).term = Terminator::Switch {
                value: None,
                targets,
            };
        }

        // the `finally` part runs on every way out
        self.st.handler = outer;
        if let (Some(fb), Some(fc)) = (fin, finally) {
            self.st.cur = fb;
            if let Some(b) = kids(fc).iter().find(|k| kind_of(**k, "block")) {
                self.block(*b);
            }
            let reraise = self.new_block();
            self.st.f.block_mut(reraise).term = Terminator::Raise(None);
            self.set_term(Terminator::Switch {
                value: None,
                targets: vec![join, reraise],
            });
        }
        self.st.cur = join;
    }

    // ---- expressions ----

    fn expr(&mut self, n: Node<'t>) -> Operand {
        match n.kind() {
            "identifier" => Operand::Var(self.lookup(self.text(n))),
            "integer" => {
                let t = self.text(n).replace('_', "");
                let v = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                    i64::from_str_radix(h, 16).ok()
                } else if let Some(o) = t.strip_prefix("0o").or_else(|| t.strip_prefix("0O")) {
                    i64::from_str_radix(o, 8).ok()
                } else if let Some(b) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) {
                    i64::from_str_radix(b, 2).ok()
                } else {
                    t.parse().ok()
                };
                Operand::Const(match v {
                    Some(i) => Const::Int(i),
                    None => Const::Float(t),
                })
            }
            "float" => Operand::Const(Const::Float(self.text(n).into())),
            "true" => Operand::Const(Const::Bool(true)),
            "false" => Operand::Const(Const::Bool(false)),
            "none" | "ellipsis" => Operand::Const(Const::None),
            "string" => self.string(n),
            "concatenated_string" => {
                let parts: Vec<Node<'t>> = kids(n);
                self.fold("+", parts, n)
            }
            "parenthesized_expression"
            | "await"
            | "list_splat"
            | "dictionary_splat"
            | "keyword_argument"
            | "yield" => {
                let inner = if n.kind() == "keyword_argument" {
                    field(n, "value")
                } else {
                    kids(n).first().copied()
                };
                let v = inner.map(|i| self.expr(i));
                if n.kind() == "yield" {
                    return Operand::Const(Const::None);
                }
                v.unwrap_or(Operand::Const(Const::None))
            }
            "attribute" => {
                if let Some(q) = self.dotted(n) {
                    return self.value(Rvalue::Global(q), n);
                }
                let (Some(obj), Some(attr)) = (field(n, "object"), field(n, "attribute")) else {
                    return Operand::Const(Const::None);
                };
                let base = self.expr(obj);
                let name = self.text(attr).to_string();
                self.value(Rvalue::Field { base, name }, n)
            }
            "subscript" => {
                let Some(v) = field(n, "value") else {
                    return Operand::Const(Const::None);
                };
                let base = self.expr(v);
                let index = match field(n, "subscript") {
                    Some(i) if i.kind() == "slice" => {
                        for k in kids(i) {
                            self.expr(k);
                        }
                        Operand::Const(Const::None)
                    }
                    Some(i) => self.expr(i),
                    None => Operand::Const(Const::None),
                };
                self.value(Rvalue::Index { base, index }, n)
            }
            "call" => self.call(n),
            "binary_operator" | "boolean_operator" => {
                let (Some(l), Some(r)) = (field(n, "left"), field(n, "right")) else {
                    return Operand::Const(Const::None);
                };
                let op = field(n, "operator")
                    .map(|o| self.text(o).to_string())
                    .unwrap_or_default();
                let a = self.expr(l);
                let b = self.expr(r);
                self.value(Rvalue::Binary { op, a, b }, n)
            }
            "comparison_operator" => {
                let parts = kids(n);
                self.fold("cmp", parts, n)
            }
            "not_operator" | "unary_operator" => {
                let op = if n.kind() == "not_operator" {
                    "not".to_string()
                } else {
                    field(n, "operator")
                        .map(|o| self.text(o).to_string())
                        .unwrap_or_default()
                };
                let Some(arg) = field(n, "argument") else {
                    return Operand::Const(Const::None);
                };
                let a = self.expr(arg);
                self.value(Rvalue::Unary { op, a }, n)
            }
            "conditional_expression" => self.conditional(n),
            "named_expression" => {
                let (Some(name), Some(value)) = (field(n, "name"), field(n, "value")) else {
                    return Operand::Const(Const::None);
                };
                let v = self.expr(value);
                self.assign_name(self.text(name), v.clone(), n);
                v
            }
            "list" | "tuple" | "set" | "expression_list" | "pattern_list" => {
                let name = match n.kind() {
                    "list" => "<list>",
                    "set" => "<set>",
                    _ => "<tuple>",
                };
                let args = kids(n).into_iter().map(|k| self.expr(k)).collect();
                self.construct(name, args, n)
            }
            "dictionary" => {
                // an entry with a constant string for its key is like a keyword argument
                let mut args = Vec::new();
                let mut kwargs = Vec::new();
                for k in kids(n) {
                    let (Some(key), Some(value)) = (field(k, "key"), field(k, "value")) else {
                        args.push(self.expr(k));
                        continue;
                    };
                    let key = self.expr(key);
                    let value = self.expr(value);
                    if let Operand::Const(Const::Str(s)) = key {
                        kwargs.push((s, value));
                    } else {
                        args.extend([key, value]);
                    }
                }
                self.construct_with("<dict>", args, kwargs, n)
            }
            "list_comprehension"
            | "set_comprehension"
            | "dictionary_comprehension"
            | "generator_expression" => self.comprehension(n),
            "lambda" => {
                let symbol = self
                    .unit
                    .add_symbol(self.st.scope, "<lambda>", SymbolKind::Function);
                self.pending.push_back(Pending::Lambda {
                    node: n,
                    parent: self.st.scope,
                    symbol,
                });
                Operand::Var(symbol)
            }
            "ERROR" | "comment" | "line_continuation" => Operand::Const(Const::None),
            "slice" => {
                for k in kids(n) {
                    self.expr(k);
                }
                Operand::Const(Const::None)
            }
            _ => {
                self.unsupported(n);
                for k in kids(n) {
                    self.expr(k);
                }
                Operand::Const(Const::None)
            }
        }
    }

    fn construct(&mut self, name: &str, args: Vec<Operand>, n: Node<'t>) -> Operand {
        self.construct_with(name, args, Vec::new(), n)
    }

    fn construct_with(
        &mut self,
        name: &str,
        args: Vec<Operand>,
        kwargs: Vec<(String, Operand)>,
        n: Node<'t>,
    ) -> Operand {
        let t = self.temp();
        self.emit(
            StmtKind::Call {
                dst: Some(t),
                callee: Callee::Named(name.into()),
                args,
                kwargs,
                refs: vec![],
            },
            n,
        );
        Operand::Var(t)
    }

    /// `a op b op c ...` as a left fold of binary operations.
    fn fold(&mut self, op: &str, parts: Vec<Node<'t>>, n: Node<'t>) -> Operand {
        let mut iter = parts.into_iter();
        let Some(first) = iter.next() else {
            return Operand::Const(Const::None);
        };
        let mut acc = self.expr(first);
        for p in iter {
            let b = self.expr(p);
            acc = self.value(
                Rvalue::Binary {
                    op: op.into(),
                    a: acc,
                    b,
                },
                n,
            );
        }
        acc
    }

    fn string(&mut self, n: Node<'t>) -> Operand {
        let mut text = String::new();
        let mut parts: Vec<Operand> = Vec::new();
        let mut interpolated = false;
        for k in kids(n) {
            match k.kind() {
                "string_content" => text.push_str(self.text(k)),
                "interpolation" => {
                    interpolated = true;
                    if !text.is_empty() {
                        parts.push(Operand::Const(Const::Str(std::mem::take(&mut text))));
                    }
                    if let Some(e) = field(k, "expression") {
                        parts.push(self.expr(e));
                    }
                }
                _ => {}
            }
        }
        if !interpolated {
            return Operand::Const(Const::Str(text));
        }
        if !text.is_empty() {
            parts.push(Operand::Const(Const::Str(text)));
        }
        let mut iter = parts.into_iter();
        let mut acc = iter
            .next()
            .unwrap_or(Operand::Const(Const::Str(String::new())));
        for b in iter {
            acc = self.value(
                Rvalue::Binary {
                    op: "+".into(),
                    a: acc,
                    b,
                },
                n,
            );
        }
        acc
    }

    fn conditional(&mut self, n: Node<'t>) -> Operand {
        let parts = kids(n);
        if parts.len() != 3 {
            return Operand::Const(Const::None);
        }
        let result = self.temp();
        let c = self.expr(parts[1]);
        let then = self.new_block();
        let other = self.new_block();
        let join = self.new_block();
        self.set_term(Terminator::Branch {
            cond: c,
            then,
            otherwise: other,
        });
        self.st.cur = then;
        self.checked(Some(parts[1]), true);
        let a = self.expr(parts[0]);
        self.assign(result, Rvalue::Use(a), n);
        self.set_term(Terminator::Goto(join));
        self.st.cur = other;
        self.checked(Some(parts[1]), false);
        let b = self.expr(parts[2]);
        self.assign(result, Rvalue::Use(b), n);
        self.set_term(Terminator::Goto(join));
        self.st.cur = join;
        Operand::Var(result)
    }

    fn comprehension(&mut self, n: Node<'t>) -> Operand {
        let outer = self.st.scope;
        let scope = self
            .unit
            .add_scope(ScopeKind::Inner, Some(outer), "<comprehension>");
        let clauses = kids(n);
        // the loop variables belong to the comprehension
        let mut binds = Vec::new();
        for c in &clauses {
            if c.kind() == "for_in_clause"
                && let Some(left) = field(*c, "left")
            {
                self.collect_targets(left, &mut binds);
            }
        }
        for b in binds {
            if let Bind::Name(name, kind) = b
                && self.unit.declared(scope, &name).is_none()
            {
                self.unit.add_symbol(scope, name, kind);
            }
        }
        self.st.scope = scope;
        let mut elements = Vec::new();
        for c in &clauses {
            match c.kind() {
                "for_in_clause" => {
                    let iter = match field(*c, "right") {
                        Some(r) => self.expr(r),
                        None => Operand::Const(Const::None),
                    };
                    if let Some(left) = field(*c, "left") {
                        let item = self.value(
                            Rvalue::Index {
                                base: iter,
                                index: Operand::Const(Const::None),
                            },
                            left,
                        );
                        self.assign_to(left, item);
                    }
                }
                "if_clause" => {
                    for k in kids(*c) {
                        self.expr(k);
                    }
                }
                _ => {}
            }
        }
        if let Some(body) = field(n, "body") {
            if body.kind() == "pair" {
                for part in kids(body) {
                    elements.push(self.expr(part));
                }
            } else {
                elements.push(self.expr(body));
            }
        }
        let result = self.construct("<comprehension>", elements, n);
        self.st.scope = outer;
        result
    }

    fn call(&mut self, n: Node<'t>) -> Operand {
        let Some(func) = field(n, "function") else {
            return Operand::Const(Const::None);
        };
        let callee = if let Some(q) = self.dotted(func) {
            Callee::Named(q)
        } else if func.kind() == "attribute" {
            match (field(func, "object"), field(func, "attribute")) {
                (Some(obj), Some(attr)) => {
                    let recv = self.expr(obj);
                    Callee::Method {
                        recv,
                        name: self.text(attr).into(),
                    }
                }
                _ => Callee::Value(Operand::Const(Const::None)),
            }
        } else {
            Callee::Value(self.expr(func))
        };
        let mut args = Vec::new();
        let mut kwargs = Vec::new();
        if let Some(list) = field(n, "arguments") {
            if list.kind() == "argument_list" {
                for a in kids(list) {
                    match a.kind() {
                        "keyword_argument" => {
                            let name = field(a, "name")
                                .map(|x| self.text(x).to_string())
                                .unwrap_or_default();
                            let v = self.expr(a);
                            kwargs.push((name, v));
                        }
                        "dictionary_splat" => {
                            let v = self.expr(a);
                            kwargs.push(("**".to_string(), v));
                        }
                        _ => args.push(self.expr(a)),
                    }
                }
            } else {
                // a lone generator expression: `f(x for x in y)`
                args.push(self.expr(list));
            }
        }
        let t = self.temp();
        self.emit(
            StmtKind::Call {
                dst: Some(t),
                callee,
                args,
                kwargs,
                refs: vec![],
            },
            n,
        );
        Operand::Var(t)
    }
}
