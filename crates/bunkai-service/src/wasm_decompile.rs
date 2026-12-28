//! Recover Wasm operands directly into the shared pseudo-C AST.

use crate::wasm_flow::{Graph, Protected};
use crate::wasm_frame::FRAME;
use bunkai_core::arch::wasm::WasmImage;
use bunkai_core::{Flow, Function, Insn, Program};
use bunkai_decomp::ast::{self, BinOp, Expr, Stmt, Ty};
use bunkai_decomp::cfg::Cfg;
use bunkai_decomp::structure;
use bunkai_decomp::structurize::{Exit, Region, Source, Structurizer};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;
use wasmparser::{
    BinaryReader, Catch, FrameKind, FuncValidator, FunctionBody, ModuleArity, Operator, ValType,
    ValidatorResources,
};

type Validator = FuncValidator<ValidatorResources>;

/// Typed statements and stack transfers, before control flow is structured.
pub(crate) struct TypedBlocks {
    source: Blocks,
    edges: Vec<Vec<usize>>,
    params: Vec<(String, Ty)>,
    locals: BTreeMap<String, Ty>,
    initializers: Vec<Stmt>,
    ret: Ty,
    name: String,
}

pub(crate) fn type_stack(p: &Program, f: &Function) -> Result<TypedBlocks, String> {
    let image = p.bin.wasm.as_ref().ok_or("missing WebAssembly module")?;
    let function = image
        .defined_function_at(f.addr)
        .ok_or("missing WebAssembly function")?;
    let signature = &image.types[function.type_index as usize];
    let range = function
        .body
        .clone()
        .ok_or("imported function has no body")?;
    let bytes = p
        .bin
        .data
        .get(range.start as usize..range.end as usize)
        .ok_or("missing function body")?;
    let body = FunctionBody::new(BinaryReader::new(bytes, range.start));
    let mut validator = function
        .validator()
        .ok_or("missing WebAssembly function signature")?;
    validator
        .read_locals(&mut body.get_binary_reader())
        .map_err(|e| e.to_string())?;
    let params: Vec<_> = signature
        .params()
        .iter()
        .enumerate()
        .map(|(i, &ty)| (local(i as u32), c_type(ty)))
        .collect();
    let mut locals = BTreeMap::new();
    let mut initializers = Vec::new();
    for index in params.len() as u32..validator.len_locals() {
        let ty = validator
            .get_local_type(index)
            .ok_or("missing local type")?;
        let name = local(index);
        locals.insert(name.clone(), c_type(ty));
        let init = match ty {
            ValType::Ref(_) => Expr::Name("NULL".into()),
            ValType::V128 => intrinsic("v128_const", vec![Expr::Int(0), Expr::Int(0)]),
            _ => Expr::Int(0),
        };
        initializers.push(Stmt::Assign(name, init));
    }

    let mut source = Blocks::new(f);
    let sites: HashMap<_, _> = f
        .blocks
        .iter()
        .enumerate()
        .flat_map(|(block, b)| b.insns.iter().map(move |insn| (insn.addr, (block, insn))))
        .collect();
    source.add_tries(p, image, f, &sites)?;
    // for each open control frame, the `try` it belongs to and the clause being read
    let mut frames: Vec<Option<(u64, Option<usize>)>> = vec![None];
    let mut reader = body.get_operators_reader().map_err(|e| e.to_string())?;
    while !reader.eof() {
        let addr = reader.original_position();
        let op = reader.read().map_err(|e| e.to_string())?;
        let Some(&(block, insn)) = sites.get(&addr) else {
            // Lexically dead instructions still advance the validator's control stack.
            validator.op(addr, &op).map_err(|e| e.to_string())?;
            // (a clause is reached from the body, not from the `catch` in front of it)
            follow_frames(&op, addr, &mut frames);
            if matches!(op, Operator::Catch { .. }) {
                source.bind_caught(&validator, &frames, &mut locals)?;
            }
            continue;
        };
        let loc = (addr - f.addr + 1) as u32;
        let block_end = f.blocks[block].end == insn.end();
        let mut built = Building {
            p,
            image,
            source: &mut source,
            locals: &mut locals,
            validator: &mut validator,
            block,
            loc,
            insn,
            results: signature.results(),
            frames: &frames,
        };
        built
            .emit(&op, block_end)
            .map_err(|e| format!("{} at 0x{addr:x}: {e}", insn.mnemonic))?;
        follow_frames(&op, addr, &mut frames);
        if matches!(op, Operator::Catch { .. }) {
            source.bind_caught(&validator, &frames, &mut locals)?;
        }
    }

    let mut edges: Vec<_> = f
        .blocks
        .iter()
        .map(|b| {
            b.succs
                .iter()
                .map(|s| source.index(*s))
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<_, _>>()?;
    source.connect_tries(f, &mut edges);
    // a local starts as zero, which only matters where that zero can be read
    let pointer = image.stack_pointer().map(global);
    let (read, frame) = source.simplify(&mut edges, pointer.as_deref());
    initializers.retain(|s| s.defines().any(|v| read.contains(v)));
    let used = source.mentioned();
    locals.retain(|name, _| used.contains(name));
    if let Some(size) = frame
        && used.contains(FRAME)
    {
        // (the form that the native decompiler gives its frames, and the printer reads)
        locals.insert(FRAME.into(), Ty::Other(format!("uint8_t [{size}]")));
    }
    let ret = match signature.results() {
        [] => Ty::Void,
        [ty] => c_type(*ty),
        _ => Ty::Other("wasm_tuple".into()),
    };
    Ok(TypedBlocks {
        source,
        edges,
        params,
        locals,
        initializers,
        ret,
        name: bunkai_llvm::ident(&f.name),
    })
}

impl TypedBlocks {
    pub(crate) fn structure(&self) -> Result<ast::Function, String> {
        let mut body = self.initializers.clone();
        body.extend(structured(self.source.clone(), self.edges.clone())?);
        Ok(ast::Function {
            name: self.name.clone(),
            ret: self.ret.clone(),
            params: self.params.clone(),
            variadic: false,
            locals: self.locals.clone().into_iter().collect(),
            body,
            slots: vec![],
            structs: vec![],
            reaches: Default::default(),
        })
    }
}

/// The structured body. Most ways through a function meet in its last lines, which hides where
/// they met before that. So this is also tried with these lines repeated on every way that leads
/// there, and the body with fewer jumps is taken.
fn structured(mut source: Blocks, mut edges: Vec<Vec<usize>>) -> Result<Vec<Stmt>, String> {
    let build = |source: &mut Blocks, edges: &[Vec<usize>]| {
        let mut structurizer = Structurizer::new(Cfg::new(edges));
        let mut body = structurizer.run(source, 0);
        let faithful =
            source.is_faithful(&structurizer, edges) && name_exceptions(&mut body, &source.tries);
        let body = tidy(body);
        // a body that catches the wrong exceptions is worse than any number of jumps
        let jumps = count(&body, |s| matches!(s, Stmt::Goto(_)));
        ((!faithful, jumps), body)
    };
    let (mut cost, mut body) = build(&mut source, &edges);
    if cost != (false, 0) && source.repeat_endings(&mut edges) {
        let repeated = build(&mut source, &edges);
        if repeated.0 < cost {
            (cost, body) = repeated;
        }
    }
    if cost.0 {
        return Err("the code that a `try` protects does not fit the recovered structure".into());
    }
    Ok(body)
}

/// Keeps `frames` (see [`type_stack`]) in step with the validator's control stack.
fn follow_frames(op: &Operator<'_>, addr: u64, frames: &mut Vec<Option<(u64, Option<usize>)>>) {
    use Operator::*;
    match op {
        Block { .. } | Loop { .. } | If { .. } | TryTable { .. } => frames.push(None),
        Try { .. } => frames.push(Some((addr, None))),
        Catch { .. } | CatchAll => {
            if let Some(Some((_, clause))) = frames.last_mut() {
                *clause = Some(clause.map_or(0, |c| c + 1));
            }
        }
        End | Delegate { .. } => {
            frames.pop();
        }
        _ => {}
    }
}

/// Drops the names of the exceptions that nothing uses. Returns whether the others are used
/// only in the clause that has the name.
fn name_exceptions(body: &mut [Stmt], tries: &[Try]) -> bool {
    fn uses(body: &[Stmt], name: &str) -> usize {
        let mut n = 0;
        for s in body {
            s.each_expr(&mut |e| {
                e.walk(&mut |x| n += usize::from(matches!(x, Expr::Name(v) if v == name)));
            });
        }
        n
    }
    fn drop_unused(body: &mut [Stmt], total: &mut HashMap<&str, usize>) {
        for s in body {
            for nested in s.blocks_mut() {
                drop_unused(nested, total);
            }
            if let Stmt::Try { catches, .. } = s {
                for c in catches {
                    let inside = uses(&c.body, &c.var);
                    if let Some(rest) = total.get_mut(c.var.as_str()) {
                        *rest -= inside;
                    }
                    if inside == 0 {
                        c.var.clear();
                    }
                }
            }
        }
    }
    fn rename(body: &mut [Stmt], names: &HashMap<String, String>) {
        for s in body {
            for nested in s.blocks_mut() {
                rename(nested, names);
            }
            if let Stmt::Try { catches, .. } = s {
                for c in catches {
                    if let Some(name) = names.get(&c.var) {
                        c.var.clone_from(name);
                    }
                }
            }
            // (the nested statements are done)
            let mut own = |e: &mut Expr| {
                e.walk_mut(&mut |x| {
                    if let Expr::Name(v) = x
                        && let Some(name) = names.get(v)
                    {
                        v.clone_from(name);
                    }
                });
            };
            match s {
                Stmt::If { cond: e, .. }
                | Stmt::While { cond: e, .. }
                | Stmt::DoWhile { cond: e, .. }
                | Stmt::Switch { value: e, .. } => own(e),
                Stmt::Loop(_) | Stmt::Try { .. } => {}
                s => s.each_expr_mut(&mut own),
            }
        }
    }
    let mut outside: HashMap<&str, usize> = tries
        .iter()
        .flat_map(|t| &t.clauses)
        .map(|c| (c.name.as_str(), uses(body, &c.name)))
        .collect();
    drop_unused(body, &mut outside);
    let mut names = HashMap::new();
    for s in body.iter() {
        s.walk(&mut |s| {
            if let Stmt::Try { catches, .. } = s {
                for c in catches.iter().filter(|c| !c.var.is_empty()) {
                    names.insert(c.var.clone(), exception_name(names.len() + 1));
                }
            }
        });
    }
    rename(body, &names);
    outside.values().all(|n| *n == 0)
}

fn exception_name(n: usize) -> String {
    match n {
        1 => "ex".into(),
        n => format!("ex{n}"),
    }
}

fn count(body: &[Stmt], wanted: fn(&Stmt) -> bool) -> usize {
    let mut n = 0;
    for s in body {
        s.walk(&mut |s| n += usize::from(wanted(s)));
    }
    n
}

/// Statements that a compiler puts at the end of every function (the stack pointer goes back):
/// short, and without a call or an access to memory. They can be repeated without hiding that
/// the ways through the function share work.
fn is_ending(body: &[Stmt], end: &Stmt) -> bool {
    let simple = |s: &Stmt| {
        let mut plain = true;
        s.each_expr_shallow(&mut |e| plain &= !e.has_call());
        plain
    };
    let last = match end {
        Stmt::Return(_) => simple(end),
        // `__wasm_unreachable()`
        Stmt::Expr(_) => true,
        _ => false,
    };
    let own = |s: &&Stmt| !matches!(s, Stmt::Loc(_));
    last && body.iter().filter(own).count() <= 2
        && body.iter().filter(own).all(|s| {
            simple(s)
                && match s {
                    Stmt::Assign(..) => true,
                    // a global variable
                    Stmt::Store { ptr, .. } => matches!(ptr, Expr::AddrOf(_)),
                    _ => false,
                }
        })
}

/// Writes the end of the function instead of a jump to it.
fn repeat_endings(body: &mut Vec<Stmt>) {
    fn find(body: &mut [Stmt], endings: &mut HashMap<String, Vec<Stmt>>) {
        for i in 0..body.len() {
            if let Stmt::Label(label) = &body[i] {
                let label = label.clone();
                let rest = &body[i + 1..];
                if let Some(end) = rest.iter().position(Stmt::is_terminator) {
                    let kept = |s: &&Stmt| !matches!(s, Stmt::Label(_));
                    let before: Vec<Stmt> = rest[..end].iter().filter(kept).cloned().collect();
                    if is_ending(&before, &rest[end]) {
                        let end = std::iter::once(rest[end].clone());
                        endings.insert(label, before.into_iter().chain(end).collect());
                    }
                }
            }
            for nested in body[i].blocks_mut() {
                find(nested, endings);
            }
        }
    }
    fn replace(body: &mut Vec<Stmt>, endings: &HashMap<String, Vec<Stmt>>) {
        for mut s in std::mem::take(body) {
            for nested in s.blocks_mut() {
                replace(nested, endings);
            }
            match &s {
                Stmt::Goto(label) if endings.contains_key(label) => {
                    body.extend(endings[label].iter().cloned());
                }
                _ => body.push(s),
            }
        }
    }
    let mut endings = HashMap::new();
    find(body, &mut endings);
    if !endings.is_empty() {
        replace(body, &endings);
    }
}

/// The usual forms of `if` and loops, without the labels that nothing jumps to.
fn tidy(mut body: Vec<Stmt>) -> Vec<Stmt> {
    repeat_endings(&mut body);
    let mut body = structure::opt(body);
    // moving code into or out of a `try` would change which exceptions it catches
    if count(&body, |s| matches!(s, Stmt::Try { .. })) == 0 {
        bunkai_decomp::exits::settle(&mut body);
    }
    let mut targets = HashSet::new();
    for s in &body {
        s.walk(&mut |s| {
            if let Stmt::Goto(label) = s {
                targets.insert(label.clone());
            }
        });
    }
    structure::prune_labels(&mut body, &targets);
    // a branch with nothing but a label in it is empty now
    structure::opt(body)
}

/// A `try` or `try_table` that becomes a statement. The block that ends with the instruction
/// leads to its body and to the clauses.
#[derive(Clone)]
struct Try {
    /// the address of the instruction
    addr: u64,
    /// the addresses of the protected instructions
    body: Range<u64>,
    /// the block that ends with the instruction
    node: usize,
    clauses: Vec<Clause>,
    /// what a `delegate` at the end of the body does with every exception
    delegate: Option<Expr>,
}

#[derive(Clone)]
struct Clause {
    /// what it catches
    tag: String,
    /// the exception
    name: String,
    /// The block that stands for entering the clause: others can lead to the code of a clause
    /// too, without an exception.
    entry: usize,
    target: u64,
}

#[derive(Clone)]
struct Blocks {
    indices: HashMap<u64, usize>,
    addrs: Vec<u64>,
    body: Vec<Vec<Stmt>>,
    exits: Vec<(Option<u32>, Exit)>,
    transfers: HashMap<(usize, usize), Vec<Stmt>>,
    tries: Vec<Try>,
    /// Where each block is, to tell the `try`s around it: its address, or for the entry of a
    /// clause that of the `try`.
    sites: Vec<u64>,
    /// may raise an exception that a `try` can catch
    throwing: Vec<bool>,
}

impl Blocks {
    fn new(f: &Function) -> Self {
        let addrs: Vec<_> = f.blocks.iter().map(|b| b.start).collect();
        Self {
            indices: addrs.iter().enumerate().map(|(i, &a)| (a, i)).collect(),
            body: vec![vec![]; addrs.len()],
            exits: vec![(None, Exit::Leave); addrs.len()],
            sites: addrs.clone(),
            throwing: f
                .blocks
                .iter()
                .map(|b| {
                    b.insns.iter().any(|i| {
                        matches!(i.flow, Flow::Call | Flow::IndirectCall)
                            || matches!(&*i.mnemonic, "throw" | "throw_ref" | "rethrow")
                    })
                })
                .collect(),
            addrs,
            transfers: HashMap::new(),
            tries: Vec::new(),
        }
    }

    /// Finds the `try`s of the function that can catch something or pass it on.
    fn add_tries(
        &mut self,
        p: &Program,
        image: &WasmImage,
        f: &Function,
        sites: &HashMap<u64, (usize, &Insn)>,
    ) -> Result<(), String> {
        let end = f.blocks.last().map_or(f.addr, |b| b.end);
        let mut named = 0;
        for (addr, t) in image.tries_in(f.addr..end) {
            let Some(&(node, insn)) = sites.get(&addr) else {
                continue;
            };
            if t.body.is_empty() || (t.catches.is_empty() && t.delegate.is_none()) {
                continue;
            }
            if f.blocks[node].end != insn.end() {
                return Err(format!("missing basic block at 0x{:x}", t.body.start));
            }
            let mut clauses = Vec::new();
            for catch in &t.catches {
                named += 1;
                let tag = match catch.tag {
                    Some(tag) => tag_name(p, image, tag),
                    None => "...".into(),
                };
                let entry = self.body.len();
                self.body.push(vec![]);
                let target = self.index(catch.target)?;
                self.exits.push((None, Exit::Jump(target)));
                self.addrs.push(catch.target);
                self.sites.push(addr);
                self.throwing.push(false);
                clauses.push(Clause {
                    tag,
                    name: exception_name(named),
                    entry,
                    target: catch.target,
                });
            }
            let delegate = t.delegate.map(|to| match to {
                None => intrinsic("delegate_to_caller", vec![]),
                Some(to) => {
                    let skipped = self
                        .tries
                        .iter()
                        .filter(|between| between.addr > to && between.body.contains(&addr));
                    intrinsic("delegate", vec![Expr::Int(skipped.count() as i128)])
                }
            });
            self.throwing[node] = true;
            self.tries.push(Try {
                addr,
                body: t.body.clone(),
                node,
                clauses,
                delegate,
            });
        }
        Ok(())
    }

    /// Whether some `try` protects the instruction at `addr`.
    fn is_protected(&self, addr: u64) -> bool {
        self.tries.iter().any(|t| t.body.contains(&addr))
    }

    fn try_at(&self, addr: u64) -> Option<&Try> {
        self.tries.iter().find(|t| t.addr == addr)
    }

    /// After a `catch`: the values that the exception carries are on the operand stack.
    fn bind_caught(
        &mut self,
        validator: &Validator,
        frames: &[Option<(u64, Option<usize>)>],
        locals: &mut BTreeMap<String, Ty>,
    ) -> Result<(), String> {
        let Some(&Some((addr, Some(clause)))) = frames.last() else {
            return Err("missing `try`".into());
        };
        let Some(clause) = self.try_at(addr).map(|t| &t.clauses[clause]) else {
            return Ok(());
        };
        let (entry, name) = (clause.entry, clause.name.clone());
        let frame = validator.get_control_frame(0).ok_or("missing `catch`")?;
        let base = frame.height as u32;
        let height = validator.operand_stack_height();
        for slot in base..height {
            let ty = validator
                .get_operand_type((height - slot - 1) as usize)
                .flatten()
                .ok_or("missing type of a caught value")?;
            let value = exception_value(&name, slot - base);
            let variable = stack(slot, ty);
            locals.insert(variable.clone(), c_type(ty));
            self.body[entry].push(Stmt::Assign(variable, value));
        }
        Ok(())
    }

    /// Adds the ways into the clauses to `edges`. What a clause starts with is written in its
    /// first block if nothing else leads there.
    fn connect_tries(&mut self, f: &Function, edges: &mut Vec<Vec<usize>>) {
        edges.resize(self.body.len(), vec![]);
        for t in &self.tries {
            for c in &t.clauses {
                edges[t.node].push(c.entry);
                if let Exit::Jump(target) = self.exits[c.entry].1 {
                    edges[c.entry].push(target);
                }
            }
        }
        let mut ways = vec![0usize; edges.len()];
        edges.iter().flatten().for_each(|&to| ways[to] += 1);
        for t in &self.tries {
            for c in &t.clauses {
                let to = edges[c.entry][0];
                let mut values = std::mem::take(&mut self.body[c.entry]);
                if values.is_empty() {
                    continue;
                }
                values.insert(0, Stmt::Loc((c.target - f.addr + 1) as u32));
                if ways[to] == 1 {
                    values.append(&mut self.body[to]);
                    self.body[to] = values;
                } else {
                    self.body[c.entry] = values;
                }
            }
        }
    }

    /// The indices of the `try`s around a block, by the block that leads to each.
    fn tries_around(&self, b: usize) -> Vec<usize> {
        let around = self
            .tries
            .iter()
            .filter(|t| t.body.contains(&self.sites[b]));
        around.map(|t| t.node).collect()
    }

    /// Whether every block that can throw was written inside exactly the `try`s around it.
    fn is_faithful(&self, structurizer: &Structurizer, edges: &[Vec<usize>]) -> bool {
        if self.tries.is_empty() {
            return true;
        }
        let mut seen = vec![false; edges.len()];
        let mut work = vec![0];
        while let Some(b) = work.pop() {
            if !std::mem::replace(&mut seen[b], true) {
                work.extend(&edges[b]);
            }
        }
        (0..edges.len()).filter(|&b| seen[b]).all(|b| {
            let mut around = structurizer.regions_of(b).to_vec();
            around.sort_unstable();
            let mut expected = self.tries_around(b);
            expected.sort_unstable();
            structurizer.is_emitted(b) && (!self.throwing[b] || around == expected)
        })
    }
    fn index(&self, addr: u64) -> Result<usize, String> {
        self.indices
            .get(&addr)
            .copied()
            .ok_or_else(|| format!("missing basic block at 0x{addr:x}"))
    }
}

impl Blocks {
    /// Gives every way into a block that only ends the function its own copy of the block.
    /// Returns whether there was one.
    fn repeat_endings(&mut self, edges: &mut Vec<Vec<usize>>) -> bool {
        let mut repeated = false;
        for ending in 1..self.body.len() {
            let Exit::End(end) = &self.exits[ending].1 else {
                continue;
            };
            if !is_ending(&self.body[ending], end) {
                continue;
            }
            // the first way in keeps the block
            let mut first = true;
            for from in 0..edges.len() {
                for way in 0..edges[from].len() {
                    if edges[from][way] != ending || std::mem::take(&mut first) {
                        continue;
                    }
                    let copy = self.body.len();
                    self.body.push(self.body[ending].clone());
                    self.exits.push(self.exits[ending].clone());
                    self.addrs.push(self.addrs[ending]);
                    self.sites.push(self.sites[ending]);
                    self.throwing.push(self.throwing[ending]);
                    edges.push(vec![]);
                    edges[from][way] = copy;
                    if let Some(copies) = self.transfers.get(&(from, ending)) {
                        let copies = copies.clone();
                        self.transfers.insert((from, copy), copies);
                    }
                    match &mut self.exits[from].1 {
                        Exit::Jump(to) => *to = copy,
                        Exit::Branch { then, els, .. } => {
                            // both arms may lead there: the copy is for one of them
                            *(if *then == ending { then } else { els }) = copy;
                        }
                        // (the entry of a clause ends nothing)
                        Exit::Region { body, .. } => *body = copy,
                        Exit::Switch { groups, .. } => {
                            for g in groups.iter_mut().filter(|g| g.0 == ending) {
                                g.0 = copy;
                            }
                        }
                        _ => {}
                    }
                    repeated = true;
                }
            }
        }
        repeated
    }

    /// Fold the stack temporaries into expressions, and drop the ones nothing uses. Returns the
    /// variables that some path reads before it sets them, and the size of the stack frame.
    fn simplify(
        &mut self,
        edges: &mut [Vec<usize>],
        pointer: Option<&str>,
    ) -> (HashSet<String>, Option<i128>) {
        let protected = self.tries.iter().map(|t| Protected {
            covered: (0..self.body.len())
                .filter(|&b| t.body.contains(&self.sites[b]))
                .collect(),
            node: t.node,
            entries: t.clauses.iter().map(|c| c.entry).collect(),
        });
        let protected = protected.collect();
        Graph {
            body: &mut self.body,
            exits: &mut self.exits,
            transfers: &mut self.transfers,
            edges,
            throwing: &mut self.throwing,
            protected,
        }
        .simplify(pointer)
    }

    /// Every variable the blocks and the edges between them mention.
    fn mentioned(&self) -> HashSet<String> {
        let mut names = HashSet::new();
        let mut add = |s: &Stmt| {
            s.each_expr_shallow(&mut |e| {
                e.walk(&mut |x| {
                    if let Expr::Var(v) = x {
                        names.insert(v.clone());
                    }
                });
            });
            names.extend(s.defines().cloned());
        };
        self.body.iter().flatten().for_each(&mut add);
        self.transfers.values().flatten().for_each(&mut add);
        for (_, exit) in &self.exits {
            match exit {
                Exit::Branch { cond: e, .. } | Exit::Switch { value: e, .. } => {
                    add(&Stmt::Expr(e.clone()));
                }
                Exit::End(s) => add(s),
                _ => {}
            }
        }
        names
    }
}

impl Source for Blocks {
    fn label(&self, b: usize) -> String {
        let label = format!("loc_{:x}", self.addrs[b]);
        // a copy of another block
        match self.addrs[..b]
            .iter()
            .filter(|a| **a == self.addrs[b])
            .count()
        {
            0 => label,
            n => format!("{label}_{n}"),
        }
    }
    fn block(&mut self, b: usize) -> Vec<Stmt> {
        self.body[b].clone()
    }
    fn exit(&mut self, b: usize) -> (Option<u32>, Exit) {
        self.exits[b].clone()
    }
    fn edge(&mut self, from: usize, to: usize) -> Vec<Stmt> {
        self.transfers.get(&(from, to)).cloned().unwrap_or_default()
    }
    fn region(&self, b: usize) -> Option<Region> {
        let t = self.tries.iter().find(|t| t.node == b)?;
        let covered: Vec<bool> = self.sites.iter().map(|s| t.body.contains(s)).collect();
        // what raises no exception behaves the same inside
        let allowed = covered
            .iter()
            .zip(&self.throwing)
            .map(|(covered, throwing)| *covered || !throwing)
            .collect();
        Some(Region { covered, allowed })
    }
    fn wrap(&mut self, b: usize, body: Vec<Stmt>, arms: Vec<Vec<Stmt>>) -> Stmt {
        let Some(t) = self.tries.iter().find(|t| t.node == b) else {
            return Stmt::Loop(body);
        };
        let clauses = t.clauses.iter().zip(arms).map(|(c, body)| ast::Catch {
            types: vec![c.tag.clone()],
            var: c.name.clone(),
            body,
        });
        let delegate = t.delegate.iter().map(|e| ast::Catch {
            types: vec!["...".into()],
            var: String::new(),
            body: vec![Stmt::Expr(e.clone())],
        });
        Stmt::Try {
            body,
            catches: clauses.chain(delegate).collect(),
            finally: vec![],
        }
    }
}

struct Building<'a> {
    p: &'a Program,
    image: &'a WasmImage,
    source: &'a mut Blocks,
    locals: &'a mut BTreeMap<String, Ty>,
    validator: &'a mut Validator,
    insn: &'a Insn,
    results: &'a [ValType],
    loc: u32,
    block: usize,
    frames: &'a [Option<(u64, Option<usize>)>],
}

impl Building<'_> {
    fn emit(&mut self, op: &Operator<'_>, block_end: bool) -> Result<(), String> {
        use Operator::*;
        let height = self.validator.operand_stack_height();
        let exit = match op {
            Try { .. } | TryTable { .. } => {
                if let TryTable { try_table } = op {
                    self.bind_labels(&try_table.catches)?;
                }
                match self.source.try_at(self.insn.addr) {
                    Some(t) => Some(Exit::Region {
                        body: self.source.index(self.insn.end())?,
                        handlers: t.clauses.iter().map(|c| c.entry).collect(),
                    }),
                    None => None,
                }
            }
            Catch { .. } | CatchAll => Some(Exit::Jump(self.target()?)),
            Throw { tag_index } => {
                let ty = self.image.tags[*tag_index as usize].type_index;
                let count = self.image.types[ty as usize].params().len() as u32;
                let first = height.checked_sub(count).ok_or("missing operands")?;
                let values = (first..height)
                    .map(|i| self.operand(i))
                    .collect::<Result<_, _>>()?;
                let tag = tag_name(self.p, self.image, *tag_index);
                Some(Exit::End(Stmt::Throw(call(tag, values))))
            }
            ThrowRef => Some(Exit::End(Stmt::Throw(self.operand(height - 1)?))),
            Rethrow { relative_depth } => {
                let frame = (self.frames.len() - 1).checked_sub(*relative_depth as usize);
                let Some(&Some((addr, Some(clause)))) = frame.map(|i| &self.frames[i]) else {
                    return Err("missing `catch`".into());
                };
                let t = self.source.try_at(addr).ok_or("missing `try`")?;
                let name = t.clauses[clause].name.clone();
                Some(Exit::End(Stmt::Throw(Expr::Name(name))))
            }
            If { .. } => Some(Exit::Branch {
                cond: self.operand(height - 1)?,
                then: self.source.index(self.insn.end())?,
                els: self.target()?,
            }),
            BrIf { relative_depth } => {
                let taken = self.target()?;
                self.transfer(*relative_depth, height - 1, taken)?;
                Some(Exit::Branch {
                    cond: self.operand(height - 1)?,
                    then: taken,
                    els: self.source.index(self.insn.end())?,
                })
            }
            Br { relative_depth } => {
                let target = self.target()?;
                self.transfer(*relative_depth, height, target)?;
                Some(Exit::Jump(target))
            }
            BrTable { targets } => {
                let addresses = self
                    .image
                    .branch_table(self.insn.addr)
                    .ok_or("missing branch table")?;
                let mut groups = BTreeMap::<_, (Vec<i128>, bool)>::new();
                let depths = targets
                    .targets()
                    .chain(std::iter::once(Ok(targets.default())));
                for (case, (addr, depth)) in addresses.iter().zip(depths).enumerate() {
                    let target = self.source.index(*addr)?;
                    let group = match groups.entry(target) {
                        std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            self.transfer(depth.map_err(|e| e.to_string())?, height - 1, target)?;
                            entry.insert((Vec::new(), false))
                        }
                    };
                    if case == addresses.len() - 1 {
                        group.1 = true;
                    } else {
                        group.0.push(case as i128);
                    }
                }
                Some(Exit::Switch {
                    value: self.operand(height - 1)?,
                    groups: groups
                        .into_iter()
                        .map(|(to, (values, default))| (to, values, default))
                        .collect(),
                })
            }
            Else => Some(Exit::Jump(self.target()?)),
            End if self.insn.flow == Flow::Ret => Some(Exit::End(self.return_value(0))),
            Return => Some(Exit::End(
                self.return_value(height - self.results.len() as u32),
            )),
            Unreachable => Some(Exit::End(Stmt::Expr(intrinsic("unreachable", vec![])))),
            ReturnCall { .. } | ReturnCallIndirect { .. } => Some(self.tail_call(op, height)?),
            _ => None,
        };
        if exit.is_some()
            || matches!(
                op,
                Nop | Block { .. }
                    | Loop { .. }
                    | End
                    | Try { .. }
                    | TryTable { .. }
                    | Delegate { .. }
            )
        {
            self.validator
                .op(self.insn.addr, op)
                .map_err(|e| e.to_string())?;
        } else {
            self.expression(op, height)?;
        }
        if block_end {
            let exit = match exit {
                Some(exit) => exit,
                None => Exit::Jump(self.source.index(self.insn.end())?),
            };
            self.source.exits[self.block] = (Some(self.loc), exit);
        }
        Ok(())
    }

    /// The catches of a `try_table` put the values of the exception where their labels take them.
    fn bind_labels(&mut self, catches: &[Catch]) -> Result<(), String> {
        for (i, catch) in catches.iter().enumerate() {
            let Some(t) = self.source.try_at(self.insn.addr) else {
                return Ok(());
            };
            let (entry, name) = (t.clauses[i].entry, t.clauses[i].name.clone());
            let (tag, label, reference) = match *catch {
                Catch::One { tag, label } => (Some(tag), label, false),
                Catch::OneRef { tag, label } => (Some(tag), label, true),
                Catch::All { label } => (None, label, false),
                Catch::AllRef { label } => (None, label, true),
            };
            let frame = self
                .validator
                .get_control_frame(label as usize)
                .ok_or("missing branch label")?;
            let base = frame.height as u32;
            let types = match tag {
                Some(tag) => {
                    let index = self.image.tags[tag as usize].type_index;
                    self.image.types[index as usize].params()
                }
                None => &[],
            };
            let values = types
                .iter()
                .enumerate()
                .map(|(i, ty)| (*ty, exception_value(&name, i as u32)));
            let whole = reference.then(|| {
                let value = intrinsic("exception_ref", vec![Expr::Name(name.clone())]);
                (ValType::Ref(wasmparser::RefType::EXN), value)
            });
            for (slot, (ty, value)) in (base..).zip(values.chain(whole)) {
                let variable = stack(slot, ty);
                self.locals.insert(variable.clone(), c_type(ty));
                self.source.body[entry].push(Stmt::Assign(variable, value));
            }
        }
        Ok(())
    }

    /// `return f(x);`
    fn tail_call(&mut self, op: &Operator<'_>, height: u32) -> Result<Exit, String> {
        // the handlers around a tail call do not catch what the callee throws
        if self.source.is_protected(self.insn.addr) {
            return Err("a tail call inside a `try` cannot be written".into());
        }
        let (pops, _) = op
            .operator_arity(self.validator)
            .ok_or("unknown operand arity")?;
        let base = height.checked_sub(pops).ok_or("missing operands")?;
        let args = (base..height)
            .map(|i| self.operand(i))
            .collect::<Result<Vec<_>, _>>()?;
        let value = match *op {
            Operator::ReturnCallIndirect {
                type_index,
                table_index,
            } => {
                // written as the call that it makes
                let mut insn = self.insn.clone();
                insn.mnemonic = "call_indirect".into();
                let call = Operator::CallIndirect {
                    type_index,
                    table_index,
                };
                operation(&call, &insn, args)
            }
            _ => {
                let name = self
                    .insn
                    .target
                    .and_then(|target| self.p.labels.get(&target))
                    .ok_or("missing callee")?;
                call(bunkai_llvm::ident(name), args)
            }
        };
        Ok(Exit::End(if self.results.is_empty() {
            self.source.body[self.block].extend([Stmt::Loc(self.loc), Stmt::Expr(value)]);
            Stmt::Return(None)
        } else {
            Stmt::Return(Some(value))
        }))
    }

    fn target(&self) -> Result<usize, String> {
        self.source
            .index(self.insn.target.ok_or("missing branch target")?)
    }

    fn operand(&self, index: u32) -> Result<Expr, String> {
        let depth = self
            .validator
            .operand_stack_height()
            .checked_sub(index + 1)
            .ok_or("missing operand")?;
        let ty = self
            .validator
            .get_operand_type(depth as usize)
            .flatten()
            .ok_or("missing operand type")?;
        Ok(Expr::Var(stack(index, ty)))
    }

    fn transfer(&mut self, depth: u32, top: u32, to: usize) -> Result<(), String> {
        let frame = self
            .validator
            .get_control_frame(depth as usize)
            .ok_or("missing branch label")?;
        let base = frame.height as u32;
        let (params, results) = self
            .validator
            .block_type_arity(frame.block_type)
            .ok_or("missing block signature")?;
        let arity = if frame.kind == FrameKind::Loop {
            params
        } else {
            results
        };
        let first_arg = top.checked_sub(arity).ok_or("missing branch operands")?;
        if first_arg == base || arity == 0 {
            return Ok(());
        }
        // Branches discard intermediate operands and keep label arguments. Copy
        // from low to high so overlapping slots retain their old values.
        let mut copies = vec![Stmt::Loc(self.loc)];
        for i in 0..arity {
            let arg = first_arg + i;
            let depth = self.validator.operand_stack_height() - arg - 1;
            let ty = self
                .validator
                .get_operand_type(depth as usize)
                .flatten()
                .ok_or("missing branch operand type")?;
            let name = stack(base + i, ty);
            self.locals.insert(name.clone(), c_type(ty));
            copies.push(Stmt::Assign(name, self.operand(arg)?));
        }
        self.source.transfers.insert((self.block, to), copies);
        Ok(())
    }

    /// The right operand of an addition or a subtraction, when it is a small negative constant
    /// that was just pushed: compilers subtract by adding one, and subtract one where that is
    /// shorter. The push goes, and the constant comes back without its sign.
    fn take_negative(&mut self, arg: &Expr, wide: bool) -> Option<i128> {
        const MOST: i128 = 1 << 20;
        let body = &mut self.source.body[self.block];
        let (Expr::Var(arg), Some(Stmt::Assign(pushed, Expr::Int(v)))) = (arg, body.last()) else {
            return None;
        };
        let k = (1i128 << if wide { 64 } else { 32 }) - v;
        if arg != pushed || !(1..=MOST).contains(&k) {
            return None;
        }
        body.pop();
        Some(k)
    }

    fn return_value(&self, base: u32) -> Stmt {
        let mut values = self
            .results
            .iter()
            .enumerate()
            .map(|(i, &ty)| Expr::Var(stack(base + i as u32, ty)));
        Stmt::Return(match self.results {
            [] => None,
            [_] => values.next(),
            _ => Some(intrinsic("tuple", values.collect())),
        })
    }

    fn expression(&mut self, op: &Operator<'_>, height: u32) -> Result<(), String> {
        use Operator::*;
        let (pops, pushes) = op
            .operator_arity(self.validator)
            .ok_or("unknown operand arity")?;
        let base = height.checked_sub(pops).ok_or("missing operands")?;
        let mut args = (base..height)
            .map(|i| self.operand(i))
            .collect::<Result<Vec<_>, _>>()?;
        let mut stmts = vec![Stmt::Loc(self.loc)];
        let expr = match op {
            I32Add | I64Add if let Some(k) = self.take_negative(&args[1], matches!(op, I64Add)) => {
                Some(Expr::bin(BinOp::Sub, args.remove(0), Expr::Int(k)))
            }
            I32Sub | I64Sub if let Some(k) = self.take_negative(&args[1], matches!(op, I64Sub)) => {
                Some(Expr::bin(BinOp::Add, args.remove(0), Expr::Int(k)))
            }
            Drop => None,
            I32Const { value } => Some(Expr::Int(i128::from(*value as u32))),
            I64Const { value } => Some(Expr::Int(i128::from(*value as u64))),
            F32Const { value } => Some(intrinsic(
                "f32_bits",
                vec![Expr::Int(i128::from(value.bits()))],
            )),
            F64Const { value } => Some(intrinsic(
                "f64_bits",
                vec![Expr::Int(i128::from(value.bits()))],
            )),
            LocalGet { local_index } => Some(Expr::Var(local(*local_index))),
            LocalSet { local_index } | LocalTee { local_index } => {
                let val = args.remove(0);
                stmts.push(Stmt::Assign(local(*local_index), val));
                // tee preserves the value that was already in the operand slot.
                None
            }
            GlobalGet { global_index } => Some(Expr::Name(global(*global_index))),
            GlobalSet { global_index } => {
                stmts.push(Stmt::Store {
                    ty: c_type(self.image.globals[*global_index as usize].ty.content_type),
                    ptr: Expr::AddrOf(Box::new(Expr::Name(global(*global_index)))),
                    val: args.remove(0),
                });
                None
            }
            Call { .. } => {
                let name = self
                    .insn
                    .target
                    .and_then(|target| self.p.labels.get(&target))
                    .ok_or("missing callee")?;
                Some(call(bunkai_llvm::ident(name), args))
            }
            Select | TypedSelect { .. } => {
                let mut it = args.into_iter();
                let (yes, no, cond) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
                Some(Expr::Cond(Box::new(cond), Box::new(yes), Box::new(no)))
            }
            _ => Some(operation(op, self.insn, args)),
        };
        self.validator
            .op(self.insn.addr, op)
            .map_err(|e| e.to_string())?;
        if let Some(expr) = expr {
            let mut names = Vec::new();
            for depth in (0..pushes).rev() {
                let ty = self
                    .validator
                    .get_operand_type(depth as usize)
                    .flatten()
                    .ok_or("missing result type")?;
                let name = stack(base + pushes - depth - 1, ty);
                self.locals.insert(name.clone(), c_type(ty));
                names.push(name);
            }
            stmts.push(match names.as_slice() {
                [] => Stmt::Expr(expr),
                [name] => Stmt::Assign(name.clone(), expr),
                _ => Stmt::Results(names, expr),
            });
        }
        if stmts.len() > 1 {
            self.source.body[self.block].extend(stmts);
        }
        Ok(())
    }
}

fn push_memarg(args: &mut Vec<Expr>, memarg: &wasmparser::MemArg) {
    args.push(Expr::Int(i128::from(memarg.offset)));
    if memarg.align != memarg.max_align {
        args.push(Expr::Int(1_i128 << memarg.align));
    }
}

fn operation(op: &Operator<'_>, insn: &Insn, mut args: Vec<Expr>) -> Expr {
    if let Some(op) = integer_operator(&insn.mnemonic) {
        let right = args.pop().unwrap();
        return Expr::bin(op, args.pop().unwrap(), right);
    }
    if let Some(e) = readable(&insn.mnemonic, &args) {
        return e;
    }
    // The intrinsic represents the Wasm operation and its exact semantics,
    // including traps, access widths, conversion rules and overflow checks.
    use Operator::*;
    match op {
        I32Load { memarg }
        | I64Load { memarg }
        | F32Load { memarg }
        | F64Load { memarg }
        | I32Load8S { memarg }
        | I32Load8U { memarg }
        | I32Load16S { memarg }
        | I32Load16U { memarg }
        | I64Load8S { memarg }
        | I64Load8U { memarg }
        | I64Load16S { memarg }
        | I64Load16U { memarg }
        | I64Load32S { memarg }
        | I64Load32U { memarg }
        | I32Store { memarg }
        | I64Store { memarg }
        | F32Store { memarg }
        | F64Store { memarg }
        | I32Store8 { memarg }
        | I32Store16 { memarg }
        | I64Store8 { memarg }
        | I64Store16 { memarg }
        | I64Store32 { memarg }
        | V128Load { memarg }
        | V128Load8x8S { memarg }
        | V128Load8x8U { memarg }
        | V128Load16x4S { memarg }
        | V128Load16x4U { memarg }
        | V128Load32x2S { memarg }
        | V128Load32x2U { memarg }
        | V128Load8Splat { memarg }
        | V128Load16Splat { memarg }
        | V128Load32Splat { memarg }
        | V128Load64Splat { memarg }
        | V128Load32Zero { memarg }
        | V128Load64Zero { memarg }
        | V128Store { memarg } => push_memarg(&mut args, memarg),
        V128Load8Lane { memarg, lane }
        | V128Load16Lane { memarg, lane }
        | V128Load32Lane { memarg, lane }
        | V128Load64Lane { memarg, lane }
        | V128Store8Lane { memarg, lane }
        | V128Store16Lane { memarg, lane }
        | V128Store32Lane { memarg, lane }
        | V128Store64Lane { memarg, lane } => {
            push_memarg(&mut args, memarg);
            args.push(Expr::Int(i128::from(*lane)));
        }
        I8x16ExtractLaneS { lane }
        | I8x16ExtractLaneU { lane }
        | I8x16ReplaceLane { lane }
        | I16x8ExtractLaneS { lane }
        | I16x8ExtractLaneU { lane }
        | I16x8ReplaceLane { lane }
        | I32x4ExtractLane { lane }
        | I32x4ReplaceLane { lane }
        | I64x2ExtractLane { lane }
        | I64x2ReplaceLane { lane }
        | F32x4ExtractLane { lane }
        | F32x4ReplaceLane { lane }
        | F64x2ExtractLane { lane }
        | F64x2ReplaceLane { lane } => args.push(Expr::Int(i128::from(*lane))),
        I8x16Shuffle { lanes } => {
            args.extend(lanes.iter().map(|&lane| Expr::Int(i128::from(lane))));
        }
        // the low and the high half
        V128Const { value } => {
            let value = u128::from_le_bytes(*value.bytes());
            args.extend([value as u64, (value >> 64) as u64].map(|half| Expr::Int(half.into())));
        }
        // the first memory goes without saying
        MemorySize { mem: 0 }
        | MemoryGrow { mem: 0 }
        | MemoryFill { mem: 0 }
        | MemoryCopy {
            dst_mem: 0,
            src_mem: 0,
        } => {}
        MemorySize { mem } | MemoryGrow { mem } | MemoryFill { mem } => {
            args.push(Expr::Int(i128::from(*mem)));
        }
        MemoryCopy { dst_mem, src_mem } => {
            args.extend([dst_mem, src_mem].map(|mem| Expr::Int(i128::from(*mem))));
        }
        MemoryInit { data_index, mem } => {
            args.push(Expr::Int(i128::from(*data_index)));
            if *mem != 0 {
                args.push(Expr::Int(i128::from(*mem)));
            }
        }
        _ if !insn.op_str.is_empty() => args.push(Expr::Str(insn.op_str.clone())),
        _ => {}
    }
    intrinsic(&insn.mnemonic.replace('.', "_"), args)
}

/// The operations that C writes with an operator or a cast, with the same result and no trap:
/// comparisons with zero and signed ones, shifts (the count is taken modulo the width),
/// widening and narrowing, and the conversions between integers and floats.
fn readable(mnemonic: &str, args: &[Expr]) -> Option<Expr> {
    let (ty, op) = mnemonic.split_once('.')?;
    let bits = match ty {
        "i32" => 32,
        "i64" => 64,
        _ => 0,
    };
    let signed = |e: &Expr, bits: u32| Expr::Cast {
        ty: Ty::Int(bits),
        signed: true,
        e: Box::new(e.clone()),
    };
    let unsigned = |e: Expr, bits: u32| Expr::Cast {
        ty: Ty::UInt(bits),
        signed: false,
        e: Box::new(e),
    };
    let float = |e: Expr, name: &str| Expr::Cast {
        ty: Ty::Other(name.into()),
        signed: false,
        e: Box::new(e),
    };
    let compare = |op| {
        let [a, b] = args else { return None };
        Some(Expr::bin(op, signed(a, bits), signed(b, bits)))
    };
    let shift = |op: BinOp, left: Expr| {
        let [_, count] = args else { return None };
        let count = match count {
            Expr::Int(c) => Expr::Int(c & i128::from(bits - 1)),
            c => Expr::bin(BinOp::And, c.clone(), Expr::Int(i128::from(bits - 1))),
        };
        Some(Expr::bin(op, left, count))
    };
    Some(match (ty, op, args) {
        ("i32" | "i64", "eqz", [a]) => Expr::bin(BinOp::Eq, a.clone(), Expr::Int(0)),
        ("i32" | "i64", "lt_s", _) => compare(BinOp::SLt)?,
        ("i32" | "i64", "le_s", _) => compare(BinOp::SLe)?,
        ("i32" | "i64", "gt_s", _) => compare(BinOp::SGt)?,
        ("i32" | "i64", "ge_s", _) => compare(BinOp::SGe)?,
        ("i32" | "i64", "shl", [a, _]) => shift(BinOp::Shl, a.clone())?,
        ("i32" | "i64", "shr_u", [a, _]) => shift(BinOp::LShr, a.clone())?,
        ("i32" | "i64", "shr_s", [a, _]) => unsigned(shift(BinOp::AShr, signed(a, bits))?, bits),
        ("i64", "extend_i32_u", [a]) => unsigned(a.clone(), 64),
        ("i64", "extend_i32_s", [a]) => unsigned(signed(a, 32), 64),
        ("i32", "wrap_i64", [a]) => unsigned(a.clone(), 32),
        ("i32" | "i64", "extend8_s", [a]) => unsigned(signed(&signed(a, 8), bits), bits),
        ("i32" | "i64", "extend16_s", [a]) => unsigned(signed(&signed(a, 16), bits), bits),
        ("i64", "extend32_s", [a]) => unsigned(signed(&signed(a, 32), 64), 64),
        ("f32" | "f64", "neg", [a]) => Expr::Un(ast::UnOp::Neg, Box::new(a.clone())),
        ("f32" | "f64", "div", [a, b]) => Expr::bin(BinOp::SDiv, a.clone(), b.clone()),
        ("f32" | "f64", "add", [a, b]) => Expr::bin(BinOp::Add, a.clone(), b.clone()),
        ("f32" | "f64", "sub", [a, b]) => Expr::bin(BinOp::Sub, a.clone(), b.clone()),
        ("f32" | "f64", "mul", [a, b]) => Expr::bin(BinOp::Mul, a.clone(), b.clone()),
        ("f32" | "f64", "eq", [a, b]) => Expr::bin(BinOp::Eq, a.clone(), b.clone()),
        ("f32" | "f64", "ne", [a, b]) => Expr::bin(BinOp::Ne, a.clone(), b.clone()),
        ("f32" | "f64", "lt", [a, b]) => Expr::bin(BinOp::FLt, a.clone(), b.clone()),
        ("f32" | "f64", "le", [a, b]) => Expr::bin(BinOp::FLe, a.clone(), b.clone()),
        ("f32" | "f64", "gt", [a, b]) => Expr::bin(BinOp::FGt, a.clone(), b.clone()),
        ("f32" | "f64", "ge", [a, b]) => Expr::bin(BinOp::FGe, a.clone(), b.clone()),
        ("f32", "demote_f64", [a]) => float(a.clone(), "float"),
        ("f64", "promote_f32", [a]) => float(a.clone(), "double"),
        ("f32" | "f64", op, [a]) if op.starts_with("convert_i") => {
            let name = if ty == "f32" { "float" } else { "double" };
            let from = if op.contains("i32") { 32 } else { 64 };
            let value = if op.ends_with("_s") {
                signed(a, from)
            } else {
                a.clone()
            };
            float(value, name)
        }
        _ => return None,
    })
}

fn integer_operator(mnemonic: &str) -> Option<BinOp> {
    let (ty, op) = mnemonic.split_once('.')?;
    if !matches!(ty, "i32" | "i64") {
        return None;
    }
    Some(match op {
        "add" => BinOp::Add,
        "sub" => BinOp::Sub,
        "mul" => BinOp::Mul,
        "and" => BinOp::And,
        "or" => BinOp::Or,
        "xor" => BinOp::Xor,
        "eq" => BinOp::Eq,
        "ne" => BinOp::Ne,
        "lt_u" => BinOp::ULt,
        "le_u" => BinOp::ULe,
        "gt_u" => BinOp::UGt,
        "ge_u" => BinOp::UGe,
        _ => return None,
    })
}

fn tag_name(p: &Program, image: &WasmImage, tag: u32) -> String {
    let tag = &image.tags[tag as usize];
    bunkai_llvm::ident(p.labels.get(&tag.addr).unwrap_or(&tag.name))
}

/// A value that an exception carries.
fn exception_value(exception: &str, index: u32) -> Expr {
    let index = Expr::Int(i128::from(index));
    intrinsic("exception_value", vec![Expr::Name(exception.into()), index])
}

fn intrinsic(name: &str, args: Vec<Expr>) -> Expr {
    call(format!("__wasm_{name}"), args)
}

fn call(name: String, args: Vec<Expr>) -> Expr {
    Expr::Call {
        callee: Box::new(Expr::Global(name)),
        args,
    }
}

fn global(index: u32) -> String {
    format!("global_{index}")
}

fn local(index: u32) -> String {
    format!("local_{index}")
}

fn stack(index: u32, ty: ValType) -> String {
    match ty {
        ValType::Ref(_) => format!("s{index}_ref"),
        _ => format!("s{index}_{ty}"),
    }
}

fn c_type(ty: ValType) -> Ty {
    match ty {
        ValType::I32 => Ty::UInt(32),
        ValType::I64 => Ty::UInt(64),
        ValType::F32 => Ty::Other("float".into()),
        ValType::F64 => Ty::Other("double".into()),
        ValType::V128 => Ty::Other("wasm_v128".into()),
        ValType::Ref(_) => Ty::Other("wasm_ref".into()),
    }
}
