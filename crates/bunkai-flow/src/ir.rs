//! The analysis IR: functions of basic blocks holding three-address
//! statements, plus a symbol table whose entries carry their scope.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockId(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VarId(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopeId(pub u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FuncId(pub u32);

impl BlockId {
    pub fn index(self) -> usize {
        self.0 as usize
    }
}
impl VarId {
    pub fn index(self) -> usize {
        self.0 as usize
    }
}
impl ScopeId {
    pub fn index(self) -> usize {
        self.0 as usize
    }
}
impl FuncId {
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

impl fmt::Display for BlockId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bb{}", self.0)
    }
}
impl fmt::Display for VarId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}", self.0)
    }
}

/// A source position (1-based line and column) in one file of the unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Span {
    pub file: u32,
    pub line: u32,
    pub col: u32,
    pub end_line: u32,
    pub end_col: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeKind {
    Module,
    Class,
    Function,
    /// Comprehensions and lambdas: scopes that are not functions by name.
    Inner,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub kind: ScopeKind,
    pub parent: Option<ScopeId>,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolKind {
    Local,
    Param,
    /// Declared `global` in a function: the variable lives in the module scope.
    Global,
    /// Declared `nonlocal`: the variable lives in an enclosing function scope.
    Nonlocal,
    /// A name bound by an import.
    Import,
    Function,
    Class,
    /// A compiler temporary with no source name.
    Temp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    pub scope: ScopeId,
    pub kind: SymbolKind,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Const {
    None,
    Bool(bool),
    Int(i64),
    /// Kept as text, so that no precision is lost.
    Float(String),
    Str(String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Operand {
    Var(VarId),
    Const(Const),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Callee {
    /// A call through a value (a local, a parameter, a field read).
    Value(Operand),
    /// A call to a name resolved by the front end, such as `os.system`.
    Named(String),
    /// A method call on a receiver.
    Method { recv: Operand, name: String },
}

#[derive(Debug, Clone, PartialEq)]
pub enum Rvalue {
    Use(Operand),
    Binary { op: String, a: Operand, b: Operand },
    Unary { op: String, a: Operand },
    Field { base: Operand, name: String },
    Index { base: Operand, index: Operand },
}

/// The target of a store through a container.
#[derive(Debug, Clone, PartialEq)]
pub enum Place {
    Field { base: Operand, name: String },
    Index { base: Operand, index: Operand },
}

#[derive(Debug, Clone, PartialEq)]
pub enum StmtKind {
    Assign {
        dst: VarId,
        value: Rvalue,
    },
    Store {
        place: Place,
        value: Operand,
    },
    Call {
        dst: Option<VarId>,
        callee: Callee,
        args: Vec<Operand>,
    },
    Nop,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Stmt {
    pub kind: StmtKind,
    pub span: Option<Span>,
}

impl Stmt {
    pub fn new(kind: StmtKind) -> Self {
        Stmt { kind, span: None }
    }

    pub fn at(mut self, span: Span) -> Self {
        self.span = Some(span);
        self
    }

    /// The variable this statement assigns, if any.
    pub fn def(&self) -> Option<VarId> {
        match &self.kind {
            StmtKind::Assign { dst, .. } => Some(*dst),
            StmtKind::Call { dst, .. } => *dst,
            StmtKind::Store { .. } | StmtKind::Nop => None,
        }
    }

    /// Appends the variables this statement reads.
    pub fn uses(&self, out: &mut Vec<VarId>) {
        match &self.kind {
            StmtKind::Assign { value, .. } => match value {
                Rvalue::Use(a) | Rvalue::Unary { a, .. } => push_var(a, out),
                Rvalue::Binary { a, b, .. } => {
                    push_var(a, out);
                    push_var(b, out);
                }
                Rvalue::Field { base, .. } => push_var(base, out),
                Rvalue::Index { base, index } => {
                    push_var(base, out);
                    push_var(index, out);
                }
            },
            StmtKind::Store { place, value } => {
                match place {
                    Place::Field { base, .. } => push_var(base, out),
                    Place::Index { base, index } => {
                        push_var(base, out);
                        push_var(index, out);
                    }
                }
                push_var(value, out);
            }
            StmtKind::Call { callee, args, .. } => {
                match callee {
                    Callee::Value(o) => push_var(o, out),
                    Callee::Method { recv, .. } => push_var(recv, out),
                    Callee::Named(_) => {}
                }
                for a in args {
                    push_var(a, out);
                }
            }
            StmtKind::Nop => {}
        }
    }
}

fn push_var(o: &Operand, out: &mut Vec<VarId>) {
    if let Operand::Var(v) = o {
        out.push(*v);
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Terminator {
    Goto(BlockId),
    Branch {
        cond: Operand,
        then: BlockId,
        otherwise: BlockId,
    },
    /// A multi-way jump: a `match`, or the handlers of a `try`.
    Switch {
        value: Option<Operand>,
        targets: Vec<BlockId>,
    },
    Return(Option<Operand>),
    /// Raises an exception: control goes to the block's handler, or leaves
    /// the function when the block has none.
    Raise(Option<Operand>),
    Unreachable,
}

impl Terminator {
    pub fn successors(&self) -> Vec<BlockId> {
        match self {
            Terminator::Goto(b) => vec![*b],
            Terminator::Branch {
                then, otherwise, ..
            } => vec![*then, *otherwise],
            Terminator::Switch { targets, .. } => targets.clone(),
            Terminator::Return(_) | Terminator::Raise(_) | Terminator::Unreachable => Vec::new(),
        }
    }

    pub fn uses(&self, out: &mut Vec<VarId>) {
        match self {
            Terminator::Branch { cond, .. } => push_var(cond, out),
            Terminator::Switch { value: Some(v), .. } => push_var(v, out),
            Terminator::Return(Some(v)) | Terminator::Raise(Some(v)) => push_var(v, out),
            _ => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Block {
    pub stmts: Vec<Stmt>,
    pub term: Terminator,
    /// Where control goes when a statement of this block raises: the
    /// `except` or `finally` block of the enclosing `try`. Any statement may
    /// raise, so the edge can leave from any point of the block. The front
    /// end splits blocks at the boundaries of `try` regions.
    pub handler: Option<BlockId>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Function {
    pub name: String,
    /// The scope of the function body.
    pub scope: ScopeId,
    pub params: Vec<VarId>,
    pub blocks: Vec<Block>,
    pub span: Option<Span>,
}

impl Function {
    pub const ENTRY: BlockId = BlockId(0);

    /// A function with one empty entry block that returns.
    pub fn new(name: impl Into<String>, scope: ScopeId) -> Self {
        Function {
            name: name.into(),
            scope,
            params: Vec::new(),
            blocks: vec![Block {
                stmts: Vec::new(),
                term: Terminator::Return(None),
                handler: None,
            }],
            span: None,
        }
    }

    pub fn add_block(&mut self) -> BlockId {
        self.blocks.push(Block {
            stmts: Vec::new(),
            term: Terminator::Unreachable,
            handler: None,
        });
        BlockId(self.blocks.len() as u32 - 1)
    }

    pub fn block(&self, b: BlockId) -> &Block {
        &self.blocks[b.index()]
    }

    pub fn block_mut(&mut self, b: BlockId) -> &mut Block {
        &mut self.blocks[b.index()]
    }
}

/// Everything the front end produced for one analysis target.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Unit {
    pub files: Vec<String>,
    pub scopes: Vec<Scope>,
    pub symbols: Vec<Symbol>,
    pub functions: Vec<Function>,
}

impl Unit {
    pub fn add_file(&mut self, path: impl Into<String>) -> u32 {
        self.files.push(path.into());
        self.files.len() as u32 - 1
    }

    pub fn add_scope(
        &mut self,
        kind: ScopeKind,
        parent: Option<ScopeId>,
        name: impl Into<String>,
    ) -> ScopeId {
        self.scopes.push(Scope {
            kind,
            parent,
            name: name.into(),
        });
        ScopeId(self.scopes.len() as u32 - 1)
    }

    pub fn add_symbol(
        &mut self,
        scope: ScopeId,
        name: impl Into<String>,
        kind: SymbolKind,
    ) -> VarId {
        self.symbols.push(Symbol {
            name: name.into(),
            scope,
            kind,
        });
        VarId(self.symbols.len() as u32 - 1)
    }

    pub fn add_function(&mut self, f: Function) -> FuncId {
        self.functions.push(f);
        FuncId(self.functions.len() as u32 - 1)
    }

    pub fn symbol(&self, v: VarId) -> &Symbol {
        &self.symbols[v.index()]
    }

    /// Resolves a name read in `scope` with Python's rules: the scope itself,
    /// then the enclosing function scopes (class scopes are skipped for
    /// scopes nested in them), then the module. A symbol declared `global`
    /// or `nonlocal` is followed to the scope it names.
    pub fn resolve(&self, scope: ScopeId, name: &str) -> Option<VarId> {
        let find = |s: ScopeId| {
            self.symbols
                .iter()
                .position(|sym| sym.scope == s && sym.name == name)
                .map(|i| VarId(i as u32))
        };
        let mut cur = Some(scope);
        let mut first = true;
        while let Some(s) = cur {
            let sc = &self.scopes[s.index()];
            if (first || sc.kind != ScopeKind::Class)
                && let Some(v) = find(s)
            {
                match self.symbols[v.index()].kind {
                    SymbolKind::Global => return self.resolve_in(ScopeKind::Module, s, name),
                    SymbolKind::Nonlocal => return sc.parent.and_then(|p| self.resolve(p, name)),
                    _ => return Some(v),
                }
            }
            first = false;
            cur = sc.parent;
        }
        None
    }

    fn resolve_in(&self, kind: ScopeKind, from: ScopeId, name: &str) -> Option<VarId> {
        let mut cur = Some(from);
        let mut module = None;
        while let Some(s) = cur {
            if self.scopes[s.index()].kind == kind {
                module = Some(s);
            }
            cur = self.scopes[s.index()].parent;
        }
        let m = module?;
        self.symbols
            .iter()
            .position(|sym| {
                sym.scope == m
                    && sym.name == name
                    && !matches!(sym.kind, SymbolKind::Global | SymbolKind::Nonlocal)
            })
            .map(|i| VarId(i as u32))
    }
}
