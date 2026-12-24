//! Recover Wasm operands directly into the shared pseudo-C AST.

use crate::wasm_simplify;
use bunkai_core::arch::wasm::WasmImage;
use bunkai_core::{Flow, Function, Insn, Program};
use bunkai_decomp::ast::{self, BinOp, Expr, Stmt, Ty};
use bunkai_decomp::cfg::Cfg;
use bunkai_decomp::structure;
use bunkai_decomp::structurize::{Exit, Source, Structurizer};
use std::collections::{BTreeMap, HashMap, HashSet};
use wasmparser::{
    BinaryReader, FrameKind, FuncValidator, FunctionBody, ModuleArity, Operator, ValType,
    ValidatorResources,
};

type Validator = FuncValidator<ValidatorResources>;

pub(crate) fn decompile(p: &Program, f: &Function) -> Result<ast::Function, String> {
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
        let init = if matches!(ty, ValType::Ref(_)) {
            Expr::Name("NULL".into())
        } else {
            Expr::Int(0)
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
    let mut reader = body.get_operators_reader().map_err(|e| e.to_string())?;
    while !reader.eof() {
        let addr = reader.original_position();
        let op = reader.read().map_err(|e| e.to_string())?;
        let Some(&(block, insn)) = sites.get(&addr) else {
            // Lexically dead instructions still advance the validator's control stack.
            validator.op(addr, &op).map_err(|e| e.to_string())?;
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
        };
        built
            .emit(&op, block_end)
            .map_err(|e| format!("{} at 0x{addr:x}: {e}", insn.mnemonic))?;
    }

    source.simplify();
    let edges: Vec<_> = f
        .blocks
        .iter()
        .map(|b| {
            b.succs
                .iter()
                .map(|s| source.index(*s))
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<_, _>>()?;
    // a local starts as zero, which only matters where that zero can be read
    let read = source.read_at_entry(&edges);
    initializers.retain(|s| s.defines().any(|v| read.contains(v)));
    let used = source.mentioned();
    locals.retain(|name, _| used.contains(name));
    initializers.extend(structured(source, edges));
    let ret = match signature.results() {
        [] => Ty::Void,
        [ty] => c_type(*ty),
        _ => Ty::Other("wasm_tuple".into()),
    };
    Ok(ast::Function {
        name: bunkai_llvm::ident(&f.name),
        ret,
        params,
        locals: locals.into_iter().collect(),
        body: initializers,
        slots: vec![],
        structs: vec![],
    })
}

/// The structured body. Most ways through a function meet in its last lines, which hides where
/// they met before that. So this is also tried with these lines repeated on every way that leads
/// there, and the body with fewer jumps is taken.
fn structured(mut source: Blocks, mut edges: Vec<Vec<usize>>) -> Vec<Stmt> {
    let build = |source: &mut Blocks, edges: &[Vec<usize>]| {
        let body = tidy(Structurizer::new(Cfg::new(edges)).run(source, 0));
        (count(&body, |s| matches!(s, Stmt::Goto(_))), body)
    };
    let (jumps, body) = build(&mut source, &edges);
    if jumps == 0 || !source.repeat_endings(&mut edges) {
        return body;
    }
    let (fewer, repeated) = build(&mut source, &edges);
    if fewer < jumps { repeated } else { body }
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

/// The variables that `e` reads.
fn reads(e: &Expr, names: &mut HashSet<String>) {
    e.walk(&mut |x| {
        if let Expr::Var(v) = x {
            names.insert(v.clone());
        }
    });
}

struct Blocks {
    indices: HashMap<u64, usize>,
    addrs: Vec<u64>,
    body: Vec<Vec<Stmt>>,
    exits: Vec<(Option<u32>, Exit)>,
    /// the operand stack height at the end of each block that carries values into the next
    live: Vec<u32>,
    transfers: HashMap<(usize, usize), Vec<Stmt>>,
}

impl Blocks {
    fn new(f: &Function) -> Self {
        let addrs: Vec<_> = f.blocks.iter().map(|b| b.start).collect();
        Self {
            indices: addrs.iter().enumerate().map(|(i, &a)| (a, i)).collect(),
            body: vec![vec![]; addrs.len()],
            exits: vec![(None, Exit::Leave); addrs.len()],
            live: vec![u32::MAX; addrs.len()],
            addrs,
            transfers: HashMap::new(),
        }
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
                    self.live.push(self.live[ending]);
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

    /// Fold the stack temporaries into expressions, then drop the ones nothing uses.
    fn simplify(&mut self) {
        for b in 0..self.body.len() {
            let mut edge_reads = HashSet::new();
            for ((from, _), copies) in &self.transfers {
                if *from == b {
                    for s in copies {
                        s.each_expr_shallow(&mut |e| {
                            e.walk(&mut |x| {
                                if let Expr::Var(v) = x {
                                    edge_reads.insert(v.clone());
                                }
                            });
                        });
                    }
                }
            }
            let (loc, exit) = std::mem::replace(&mut self.exits[b], (None, Exit::Leave));
            let (tail, exit) = match exit {
                Exit::Branch { cond, then, els } => (
                    Some(Stmt::Expr(cond)),
                    Exit::Branch {
                        cond: Expr::Undef,
                        then,
                        els,
                    },
                ),
                Exit::Switch { value, groups } => (
                    Some(Stmt::Expr(value)),
                    Exit::Switch {
                        value: Expr::Undef,
                        groups,
                    },
                ),
                Exit::End(s) => (Some(s), Exit::Leave),
                other => (None, other),
            };
            let had_tail = tail.is_some();
            let tail = wasm_simplify::block(&mut self.body[b], tail, self.live[b], &edge_reads);
            let exit = match (exit, tail) {
                (Exit::Branch { then, els, .. }, Some(Stmt::Expr(cond))) => {
                    Exit::Branch { cond, then, els }
                }
                (Exit::Switch { groups, .. }, Some(Stmt::Expr(value))) => {
                    Exit::Switch { value, groups }
                }
                (Exit::Leave, Some(s)) if had_tail => Exit::End(s),
                (other, _) => other,
            };
            self.exits[b] = (loc, exit);
        }
    }

    /// The variables that some path reads before it sets them.
    fn read_at_entry(&self, edges: &[Vec<usize>]) -> HashSet<String> {
        // going back over a statement: what it sets is not needed before it, what it reads is
        fn back<'s>(stmts: impl DoubleEndedIterator<Item = &'s Stmt>, live: &mut HashSet<String>) {
            for s in stmts.rev() {
                for v in s.defines() {
                    live.remove(v);
                }
                s.each_expr_shallow(&mut |e| reads(e, live));
            }
        }
        let mut before = vec![HashSet::new(); self.body.len()];
        loop {
            let mut changed = false;
            for b in (0..self.body.len()).rev() {
                let mut live = HashSet::new();
                for &to in &edges[b] {
                    let mut along: HashSet<String> = before[to].clone();
                    if let Some(copies) = self.transfers.get(&(b, to)) {
                        back(copies.iter(), &mut along);
                    }
                    live.extend(along);
                }
                match &self.exits[b].1 {
                    Exit::Branch { cond: e, .. } | Exit::Switch { value: e, .. } => {
                        reads(e, &mut live);
                    }
                    Exit::End(s) => back(std::iter::once(s), &mut live),
                    _ => {}
                }
                back(self.body[b].iter(), &mut live);
                if live != before[b] {
                    before[b] = live;
                    changed = true;
                }
            }
            if !changed {
                return before.swap_remove(0);
            }
        }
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
}

impl Building<'_> {
    fn emit(&mut self, op: &Operator<'_>, block_end: bool) -> Result<(), String> {
        use Operator::*;
        let height = self.validator.operand_stack_height();
        let exit = match op {
            Try { .. }
            | Catch { .. }
            | CatchAll
            | Delegate { .. }
            | Rethrow { .. }
            | TryTable { .. }
            | Throw { .. }
            | ThrowRef => return Err("exception handling is not supported yet".into()),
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
            _ => None,
        };
        if exit.is_some() || matches!(op, Nop | Block { .. } | Loop { .. } | End) {
            self.validator
                .op(self.insn.addr, op)
                .map_err(|e| e.to_string())?;
        } else {
            self.expression(op, height)?;
        }
        if block_end {
            self.source.live[self.block] = match &exit {
                Some(Exit::Branch { .. } | Exit::Switch { .. }) => height - 1,
                Some(Exit::End(_)) => 0,
                Some(_) => height,
                None => self.validator.operand_stack_height(),
            };
            let exit = match exit {
                Some(exit) => exit,
                None => Exit::Jump(self.source.index(self.insn.end())?),
            };
            self.source.exits[self.block] = (Some(self.loc), exit);
        }
        Ok(())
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

    /// The right operand of an addition, when it is a small negative constant that was just
    /// pushed: compilers subtract by adding one. The push goes, and the constant comes back
    /// without its sign.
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
            GlobalGet { global_index } => Some(Expr::Name(format!("global_{global_index}"))),
            GlobalSet { global_index } => {
                stmts.push(Stmt::Store {
                    ty: c_type(self.image.globals[*global_index as usize].ty.content_type),
                    ptr: Expr::AddrOf(Box::new(Expr::Name(format!("global_{global_index}")))),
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
        | I64Store32 { memarg } => {
            args.push(Expr::Int(i128::from(memarg.offset)));
            if memarg.align != memarg.max_align {
                args.push(Expr::Int(1_i128 << memarg.align));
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

fn intrinsic(name: &str, args: Vec<Expr>) -> Expr {
    call(format!("__wasm_{name}"), args)
}

fn call(name: String, args: Vec<Expr>) -> Expr {
    Expr::Call {
        callee: Box::new(Expr::Global(name)),
        args,
    }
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
