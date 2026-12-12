//! Recover Wasm operands directly into the shared pseudo-C AST.

use bunkai_core::arch::wasm::WasmImage;
use bunkai_core::{Flow, Function, Insn, Program};
use bunkai_decomp::ast::{self, BinOp, Expr, Stmt, Ty};
use bunkai_decomp::cfg::Cfg;
use bunkai_decomp::structurize::{Exit, Source, Structurizer};
use std::collections::{BTreeMap, HashMap};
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
    let mut structurizer = Structurizer::new(Cfg::new(&edges));
    initializers.extend(structurizer.run(&mut source, 0));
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

struct Blocks {
    indices: HashMap<u64, usize>,
    addrs: Vec<u64>,
    body: Vec<Vec<Stmt>>,
    exits: Vec<(Option<u32>, Exit)>,
    transfers: HashMap<(usize, usize), Vec<Stmt>>,
}

impl Blocks {
    fn new(f: &Function) -> Self {
        let addrs: Vec<_> = f.blocks.iter().map(|b| b.start).collect();
        Self {
            indices: addrs.iter().enumerate().map(|(i, &a)| (a, i)).collect(),
            body: vec![vec![]; addrs.len()],
            exits: vec![(None, Exit::Leave); addrs.len()],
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

impl Source for Blocks {
    fn label(&self, b: usize) -> String {
        format!("loc_{:x}", self.addrs[b])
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
                    ptr: Expr::Name(format!("&global_{global_index}")),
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
