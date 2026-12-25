//! Structuring: from the CFG of one IR function to an AST.
//!
//! Control flow is rebuilt by walking from the entry and following the
//! dominator / post-dominator structure:
//!
//! - a conditional branch becomes `if`; its two arms end at the branch's
//!   immediate post-dominator (the merge point), where code continues;
//! - a block that is the target of a back edge starts a loop; edges back to
//!   the header are `continue`, the edge to the loop's primary exit is `break`;
//! - `switch` becomes `switch` with the same merge rule;
//! - anything else (jumps into the middle of a region, second loop exits,
//!   a block reached twice) is a `goto` with a label, so every function
//!   comes out, however irregular.
//!
//! SSA values become expressions: a value used once is substituted into its
//! user, the rest become variables. Loads and calls are only moved while no
//! store or call is crossed, so evaluation order is kept. Phi nodes become
//! assignments on the incoming edges (as parallel copies).

use crate::ast::*;
use crate::cfg::Cfg;
use crate::datamodel::DataModel;
use crate::ir::{self, Inst, Op, Term, Value};
use crate::proto;
use crate::split;
use crate::structurize::{Exit, Source, Structurizer};
use crate::varargs::{self, Layout};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

#[derive(Default, Clone, Debug)]
pub struct Options {
    /// global name -> the string it holds (shown as a literal)
    pub strings: Arc<HashMap<String, String>>,
    /// number of arguments of functions defined elsewhere (the lifter passes six)
    pub arity: HashMap<String, usize>,
    /// address -> the string stored there (for plain integer constants that point at it)
    pub string_addrs: Arc<HashMap<u64, String>>,
    /// address -> the text a call hands over, too short to be told from other data by itself
    /// (`"r"`, `""`): shown where the callee takes a `const char *`
    pub texts: HashMap<u64, String>,
    /// sizes of `int`/`long`/pointers, for library prototypes (`None`: LP64)
    pub model: Option<DataModel>,
    /// from this position on, arguments handed to an indirect call, or passed on unchanged in the
    /// same register to a callee of unknown arity, do not make a parameter "used": `Some(0)` for
    /// ABIs with so many argument registers that most of them are only passed along (like Go's),
    /// and the first position a caller leaves unset (see [`unset_arguments`])
    pub passed_along: Option<usize>,
    /// the function has at most this many parameters (known from the binary)
    pub max_params: Option<usize>,
    /// names of the parameters passed in integer registers, in the order of the registers
    /// (known from debug information; `""` for one that has no name)
    pub param_names: Vec<String>,
    /// show reads and writes of a global as a cast pointer even when its width is known
    /// (`*(int *)&g` rather than `g`; see `bunkai_lang::Lang::typed_globals`)
    pub untyped_globals: bool,
    /// the variadic `double` arguments travel in the integer registers, as their bits (RISC-V,
    /// Windows): a `printf` conversion `%f` takes the next integer argument
    pub float_varargs_in_ints: bool,
    /// each argument has a position, which a register of either class carries (Microsoft x64:
    /// rcx or xmm0, rdx or xmm1, ...): the floating-point parameters and arguments stand at their
    /// positions instead of after the integer ones (see `bunkai_llvm::Abi::positional`)
    pub positional_floats: bool,
    /// the table that names the numbers of system calls (Linux)
    pub syscalls: Option<crate::syscall::Table>,
    /// the callees that take a variable number of arguments (see [`crate::varargs`])
    pub variadics: HashMap<String, Variadic>,
    /// which parameters and results are 32 bits wide, once all functions were looked at
    pub narrow: Option<Arc<crate::narrow::Narrow>>,
}

/// What a call to a function of the binary with a variable number of arguments has to pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Variadic {
    /// how many parameters have a name
    pub named: usize,
    /// the last of them is a format of `printf`, which says what follows
    pub format: bool,
}

/// The [`Variadic`] of `f`, if it is one. `known` says it of the functions it calls.
pub fn variadic(f: &ir::Func, known: &dyn Fn(&str) -> Option<Variadic>) -> Option<Variadic> {
    let named = f.params.len();
    let last = &f.params.last().filter(|_| f.variadic)?.0;
    let format = f.blocks.iter().flat_map(|b| &b.insts).any(|i| {
        let Op::Call {
            callee: Value::Global(g),
            args,
        } = &i.op
        else {
            return false;
        };
        let at = crate::varargs::format_of(g)
            .or_else(|| known(g).filter(|v| v.format).map(|v| v.named - 1));
        at.and_then(|k| args.get(k)) == Some(&Value::Local(last.clone()))
    });
    Some(Variadic { named, format })
}

/// What `arity_in` needs to know about the world around a function.
pub struct ArityEnv<'a> {
    /// how many arguments a callee takes, when known
    pub known: &'a dyn Fn(&str) -> Option<usize>,
    /// see [`Options::passed_along`]
    pub passed_along: Option<usize>,
}

/// The first integer argument that no value was put in, of each call to a named function. The
/// callee takes none from there on, whatever it hands on to others.
pub fn unset_arguments(f: &ir::Func) -> Vec<(&str, usize)> {
    let calls = f.blocks.iter().flat_map(|b| &b.insts);
    calls
        .filter_map(|i| match &i.op {
            Op::Call {
                callee: Value::Global(g),
                args,
            } => Some((
                g.as_str(),
                args.iter().position(|a| matches!(a, Value::Undef))?,
            )),
            _ => None,
        })
        .collect()
}

/// How many leading parameters a function really uses.
pub fn arity(f: &ir::Func) -> usize {
    arity_in(
        f,
        &ArityEnv {
            known: &|_| None,
            passed_along: None,
        },
    )
}

/// Like [`arity`], but a parameter that is only handed to a callee as an argument the callee
/// does not take (it takes fewer, or is called indirectly, from `passed_along` on) is no use.
pub fn arity_in(f: &ir::Func, env: &ArityEnv) -> usize {
    let less = crate::along::without(f, env);
    let f = less.as_ref().unwrap_or(f);
    let mut used: HashSet<&str> = HashSet::new();
    // the arguments (numbered from 1, after the callee) that are a parameter handed on in its own
    // register
    let passed_on = |args: &[Value]| -> Vec<usize> {
        args.iter()
            .enumerate()
            .filter(|(k, a)| matches!(a, Value::Local(n) if f.params.get(*k).is_some_and(|p| p.0 == *n)))
            .map(|(k, _)| k + 1)
            .collect()
    };
    let along = |args: &[Value]| -> Vec<usize> {
        let mut found = passed_on(args);
        found.retain(|k| env.passed_along.is_some_and(|from| *k > from));
        found
    };
    for b in &f.blocks {
        for i in &b.insts {
            // a recursive call handing its own parameter on in the same slot is no use of it
            let skip = match &i.op {
                Op::Call {
                    callee: Value::Global(g),
                    args,
                } if *g == f.name => passed_on(args),
                // an operation, not a function
                Op::Call {
                    callee: Value::Global(g),
                    ..
                } if g.starts_with("llvm.") => vec![],
                Op::Call {
                    callee: Value::Global(g),
                    args,
                } => match (env.known)(g) {
                    Some(n) => (n + 1..=args.len()).collect(),
                    // unknown callee: a parameter handed on in its own register is most
                    // likely just not touched (every Go function passes all nine along)
                    None => along(args),
                },
                // the same for an indirect call; a parameter moved to another register on the
                // way is used (a wrapper passing its arguments on to a closure)
                Op::Call { args, .. } => along(args),
                _ => vec![],
            };
            for (k, v) in i.op.values().into_iter().enumerate() {
                if skip.contains(&k) {
                    continue;
                }
                if let Value::Local(n) = v {
                    used.insert(n);
                }
            }
        }
        match &b.term {
            Term::CondBr(Value::Local(n), ..)
            | Term::Ret(Some(Value::Local(n)))
            | Term::Switch {
                v: Value::Local(n), ..
            } => {
                used.insert(n);
            }
            _ => {}
        }
    }
    last_used(f, |n| used.contains(n))
}

/// One past the last integer parameter `used` says is used: the parameters before it are kept
/// (an unused one keeps the place of the ones after it), and so are the floating-point ones,
/// wherever they are.
fn last_used(f: &ir::Func, used: impl Fn(&str) -> bool) -> usize {
    f.params
        .iter()
        .rposition(|(n, t)| !is_float(t) && used(n))
        .map_or(0, |i| i + 1)
}

/// The size of what an `alloca` instruction reserves: `alloca [64 x i8]`, or a single value
/// (`alloca double, align 16`).
fn alloca_bytes(t: &str) -> Option<String> {
    let ty = t.trim_start().strip_prefix("alloca ")?;
    if let Some(array) = ty.strip_prefix('[') {
        let n: String = array.chars().take_while(char::is_ascii_digit).collect();
        return (!n.is_empty()).then_some(n);
    }
    let ty = ty.split(',').next()?.trim();
    let bytes = match ty {
        "float" => 4,
        "double" | "ptr" => 8,
        "x86_fp80" | "fp128" => 16,
        t => t.strip_prefix('i')?.parse::<u32>().ok()?.div_ceil(8),
    };
    Some(bytes.to_string())
}

/// The C type of what an `alloca` instruction reserves.
fn local_type(t: &str) -> Option<String> {
    match varargs::reserved(t) {
        Some(_) => Some(varargs::LIST.into()),
        None => alloca_bytes(t).map(|n| format!("uint8_t [{n}]")),
    }
}

pub(crate) fn is_float(t: &Ty) -> bool {
    matches!(t, Ty::Other(s) if matches!(s.as_str(), "double" | "float")) || is_long(t)
}

/// A `long double` of the x87. It is passed on the stack, so it can be in the middle of the
/// integer arguments.
fn is_long(t: &Ty) -> bool {
    matches!(t, Ty::Other(s) if s == "x86_fp80")
}

/// An argument of a call that is a floating-point value.
struct FloatArg {
    e: Expr,
    long: bool,
}

struct Phi {
    dest: String,
    inc: Vec<(Value, usize)>,
    loc: Option<u32>,
}

struct S<'a> {
    f: &'a ir::Func,
    o: &'a Options,
    index: HashMap<String, usize>,
    uses: HashMap<String, Vec<usize>>,
    local_ty: HashMap<String, Ty>,
    phis: Vec<Vec<Phi>>,
    void_ret: bool,
    params: HashMap<String, String>,
    vars: HashMap<String, String>,
    var_ty: Vec<(String, Ty)>,
    next_var: usize,
    next_tmp: usize,
    /// values not materialised yet (used once, expression held until its user)
    deferred: HashMap<String, Expr>,
    /// deferred values that read memory or call, in definition order
    pending: Vec<String>,
    self_arity: usize,
    /// lowest source location among the values folded into the statement being built
    min_loc: Option<u32>,
    /// source location of each deferred value
    dloc: HashMap<String, u32>,
    /// call result -> its further result registers: (index, SSA value), see [`result_reads`]
    results: HashMap<String, Vec<(usize, String)>>,
    /// SSA values the call statement they belong to already defines
    folded: HashSet<String>,
    /// the lists of variable arguments, by the value that is their address
    lists: HashMap<String, Layout>,
    /// SSA value -> stack slot it was stored to (through phis)
    slot_of: HashMap<String, String>,
    /// C types learned from library prototypes, per SSA value
    hints: HashMap<String, Ty>,
    /// loaded value -> is it extended as a signed number (see `signedness`)
    load_signs: HashMap<String, bool>,
    model: DataModel,
    slots: Vec<(String, String)>,
    /// the value whose variable a value shares (a `phi` and what flows into it)
    coalesced: HashMap<String, String>,
}

/// The `__bunkai_retN(r)` instructions that read a further result register of the call that made
/// `r` (see `Abi::results` of the lifter), by `r`. Those whose argument is something else (a phi
/// of two calls) are left to be printed as they are.
fn result_reads(f: &ir::Func) -> HashMap<String, Vec<(usize, String)>> {
    let insts = || f.blocks.iter().flat_map(|b| &b.insts);
    let index = |i: &Inst| match &i.op {
        Op::Call {
            callee: Value::Global(g),
            args,
        } => match (g.strip_prefix("__bunkai_ret")?.parse().ok()?, &args[..]) {
            (n, [Value::Local(r)]) => Some((n, r.clone())),
            _ => None,
        },
        _ => None,
    };
    let calls: HashSet<&String> = insts()
        .filter(|i| matches!(i.op, Op::Call { .. }) && index(i).is_none())
        .filter_map(|i| i.dest.as_ref())
        .collect();
    let mut reads: HashMap<String, Vec<(usize, String)>> = HashMap::new();
    for i in insts() {
        if let (Some((n, r)), Some(d)) = (index(i), &i.dest)
            && calls.contains(&r)
        {
            reads.entry(r).or_default().push((n, d.clone()));
        }
    }
    reads
}

pub fn decompile_func(f: &ir::Func, o: &Options) -> Function {
    let env = ArityEnv {
        known: &|n| o.arity.get(n).copied(),
        passed_along: o.passed_along,
    };
    let model = o.model.unwrap_or(DataModel::LP64);
    let divided = crate::quotient::restore(f);
    let f = divided.as_ref().unwrap_or(f);
    let parts = crate::parts::separate(f);
    let f = parts.as_ref().unwrap_or(f);
    let gathered = crate::bulk::gather(f);
    let f = gathered.as_ref().unwrap_or(f);
    let widened = crate::odd::widen(f);
    let f = widened.as_ref().unwrap_or(f);
    let halves = crate::halves::lower(f);
    let f = halves.as_ref().unwrap_or(f);
    let taken = crate::along::untaken(f, &|name| integers_taken(name, &f.name, o, &model));
    let f = taken.as_ref().unwrap_or(f);
    let less = crate::along::without(f, &env);
    let f = less.as_ref().unwrap_or(f);
    let world = crate::narrow::World {
        model: &model,
        sign_extends: false,
        floats_in_ints: o.float_varargs_in_ints,
        text: &|v| {
            let at = address(v);
            let known = match v {
                Value::Global(g) => o.strings.get(g),
                _ => None,
            };
            known
                .or_else(|| o.string_addrs.get(&at?))
                .or_else(|| o.texts.get(&at?))
                .cloned()
        },
    };
    let narrow = crate::narrow::apply(f, o.narrow.as_deref(), &world);
    let mut func = structure_best(narrow.as_ref().unwrap_or(f), o);
    if !o.untyped_globals {
        typed_globals(&mut func, &f.globals);
    }
    crate::scale::apply(&mut func);
    crate::ctype::apply(&mut func);
    crate::tidy::inline_addresses(&mut func);
    crate::rebase::apply(&mut func);
    func
}

/// How many integer arguments the callee `name` takes, if that is known: what
/// [`S::trim_call`] keeps of them.
fn integers_taken(name: &str, own: &str, o: &Options, model: &DataModel) -> Option<usize> {
    if o.positional_floats
        || name == own
        || name.starts_with("llvm.")
        || name.starts_with("__bunkai")
        || o.variadics.contains_key(name)
        || PRINTF.iter().any(|p| p.0 == name)
    {
        return None;
    }
    match proto::lookup(name, model) {
        Some(p) if p.variadic => None,
        Some(p) => Some(p.int_params()),
        None => known_arity(name).or_else(|| o.arity.get(name).copied()),
    }
}

/// Reads and writes of a global variable of known width as that width (and as the signedness its
/// declaration has: signed, a byte unsigned) name the variable: `g`, not `*(int *)&g`.
fn typed_globals(func: &mut Function, globals: &HashMap<String, u32>) {
    if globals.is_empty() {
        return;
    }
    let typed = |ty: &Ty, ptr: &mut Expr, signed: bool| {
        if let Expr::Global(g) = ptr
            && let Ty::Int(bits) = *ty
            && globals.get(g.as_str()) == Some(&bits)
            && signed == (bits > 8)
        {
            let name = crate::ast::global_name(g);
            *ptr = Expr::AddrOf(Box::new(Expr::Name(name)));
        }
    };
    fn stores(body: &mut [Stmt], typed: &dyn Fn(&Ty, &mut Expr, bool)) {
        for s in body {
            if let Stmt::Store { ty, ptr, .. } = s {
                // a store writes as the declaration does (see `Stmt::Store` in `ast`)
                typed(ty, ptr, ty.bits() > 8);
            }
            for b in s.blocks_mut() {
                stores(b, typed);
            }
        }
    }
    stores(&mut func.body, &typed);
    for s in &mut func.body {
        s.each_expr_mut(&mut |e| {
            e.walk_mut(&mut |e| {
                if let Expr::Deref { ty, signed, ptr } = e {
                    typed(ty, ptr, *signed);
                }
            });
        });
    }
}

/// The best structure [`structure_once`] finds, splitting shared blocks to need fewer `goto`s.
fn structure_best(f: &ir::Func, o: &Options) -> Function {
    let (mut best, mut targets) = structure_once(f, o);
    let count = |func: &Function| {
        let mut n = 0;
        func.body.iter().for_each(|s| {
            s.walk(&mut |x| n += usize::from(matches!(x, Stmt::Goto(_))));
        });
        n
    };
    let mut gotos = count(&best);
    // Try ordinary shared tails first. A conditional copy adds incoming edges at
    // both its successors, so only keep it if it improves on that result.
    let mut current: Option<ir::Func> = None;
    for split_targets in [
        split::split,
        split::split_conditionals,
        split::split_regions,
        split::split_returns,
    ] {
        for _ in 0..MAX_SPLITS {
            if gotos == 0 {
                return best;
            }
            let Some(split) = split_targets(current.as_ref().unwrap_or(f), &targets) else {
                break;
            };
            let (candidate, next) = structure_once(&split, o);
            let remaining = count(&candidate);
            if remaining >= gotos {
                break;
            }
            (best, targets, gotos, current) = (candidate, next, remaining, Some(split));
        }
    }
    best
}

/// `c ? a : b`, or the `&&` / `||` it is when one side is a boolean constant: LLVM
/// writes `c || b` as `select i1 c, i1 true, i1 b`. The other side is then evaluated
/// only when it is needed, so it must not call anything.
fn logical(c: Expr, a: Expr, b: Expr) -> Expr {
    let calls = |e: &Expr| e.has_call();
    match (&a, &b) {
        (Expr::Bool(true), _) if !calls(&b) => Expr::bin(BinOp::LOr, c, b),
        (_, Expr::Bool(false)) if !calls(&a) => Expr::bin(BinOp::LAnd, c, a),
        (Expr::Bool(false), _) if !calls(&b) => Expr::bin(BinOp::LAnd, negate(c), b),
        (_, Expr::Bool(true)) if !calls(&a) => Expr::bin(BinOp::LOr, negate(c), a),
        _ => Expr::Cond(Box::new(c), Box::new(a), Box::new(b)),
    }
}

/// How many times a block that is the target of `goto`s is split again.
const MAX_SPLITS: usize = 3;

/// One run of the structurer, and the labels its `goto`s lead to.
fn structure_once(f: &ir::Func, o: &Options) -> (Function, HashSet<String>) {
    let index: HashMap<String, usize> = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.label.clone(), i))
        .collect();
    let target = |l: &String| index.get(l).copied();
    let succs: Vec<Vec<usize>> = f
        .blocks
        .iter()
        .map(|b| {
            let mut v: Vec<usize> = match &b.term {
                Term::Br(t) => target(t).into_iter().collect(),
                Term::CondBr(_, t, e) => target(t).into_iter().chain(target(e)).collect(),
                Term::Switch { default, cases, .. } => cases
                    .iter()
                    .filter_map(|c| target(&c.1))
                    .chain(target(default))
                    .collect(),
                _ => vec![],
            };
            let mut seen = HashSet::new();
            v.retain(|x| seen.insert(*x));
            v
        })
        .collect();
    let dead: Vec<bool> = f
        .blocks
        .iter()
        .map(|b| matches!(b.term, Term::Unreachable))
        .collect();
    let cfg = Cfg::with_dead_ends(&succs, 0, &dead);

    let results = result_reads(f);
    let lists = f.blocks.iter().flat_map(|b| &b.insts).filter_map(|i| {
        let Op::Other(t) = &i.op else { return None };
        Some((i.dest.clone()?, varargs::reserved(t)?))
    });
    let lists: HashMap<String, Layout> = lists.collect();
    let folded: HashSet<String> = results.values().flatten().map(|r| r.1.clone()).collect();
    let mut uses: HashMap<String, Vec<usize>> = HashMap::new();
    let mut local_ty = HashMap::new();
    let mut phis: Vec<Vec<Phi>> = vec![];
    for (bi, b) in f.blocks.iter().enumerate() {
        let mut ps = vec![];
        for i in &b.insts {
            if let Some(d) = &i.dest {
                local_ty.insert(d.clone(), i.ty.clone());
            }
            if let Op::Phi { incoming } = &i.op {
                let inc: Vec<(Value, usize)> = incoming
                    .iter()
                    .filter_map(|(v, l)| index.get(l).map(|p| (v.clone(), *p)))
                    .collect();
                for (v, p) in &inc {
                    if let Value::Local(n) = v {
                        uses.entry(n.clone()).or_default().push(*p);
                    }
                }
                ps.push(Phi {
                    dest: i.dest.clone().unwrap_or_default(),
                    inc,
                    loc: i.loc,
                });
            } else if !i.dest.as_ref().is_some_and(|d| folded.contains(d)) {
                for v in i.op.values() {
                    if let Value::Local(n) = v {
                        uses.entry(n.clone()).or_default().push(bi);
                    }
                }
            }
        }
        match &b.term {
            Term::CondBr(Value::Local(n), ..)
            | Term::Ret(Some(Value::Local(n)))
            | Term::Switch {
                v: Value::Local(n), ..
            } => uses.entry(n.clone()).or_default().push(bi),
            _ => {}
        }
        phis.push(ps);
    }
    let void_ret = f.blocks.iter().all(|b| match &b.term {
        Term::Ret(Some(v)) => *v == Value::Undef,
        _ => true,
    });

    let mut params = HashMap::new();
    let mut taken = HashSet::new();
    for (k, (n, _)) in f.params.iter().enumerate() {
        let mut c = n.strip_prefix("arg_").unwrap_or(n).to_string();
        if f.name == "main" && k < 3 {
            c = ["argc", "argv", "envp"][k].to_string();
        }
        if let Some(named) = o
            .param_names
            .get(k)
            .filter(|n| is_identifier(n) && !is_float(&f.params[k].1))
        {
            c = named.clone();
        }
        while !taken.insert(c.clone()) {
            c.push('_');
        }
        params.insert(n.clone(), c);
    }

    let model = o.model.unwrap_or(DataModel::LP64);
    let mut cl = classes(f);
    let slot_of = slot_classes(f, &mut cl);
    let mut hints = type_hints(f, &mut cl, &model, o.positional_floats);
    let (unsigned, load_signs) = signedness(f, &mut cl);
    // a value and its extension share a hint, which must not extend the other way
    for i in f.blocks.iter().flat_map(|b| &b.insts) {
        if let (Some(d), Op::Cast { op, .. }) = (&i.dest, &i.op)
            && let Some(h) = hints.get(d)
            && h.bits() < i.ty.bits()
            && matches!(
                (op.as_str(), h),
                ("zext", Ty::Int(_)) | ("sext", Ty::UInt(_))
            )
        {
            hints.remove(d);
        }
    }
    let of_params = f.params.iter().map(|(n, t)| (n, t));
    let insts = f.blocks.iter().flat_map(|b| &b.insts);
    let of_insts = insts.filter_map(|i| Some((i.dest.as_ref()?, &i.ty)));
    for (n, t) in of_params.chain(of_insts) {
        if let Ty::Int(bits) = *t
            && unsigned.contains(n)
        {
            hints.entry(n.clone()).or_insert(Ty::UInt(bits));
        }
        // a `float` is exactly that: the `double` of a library function it is extended to
        // (`fabs((double)x)`) says nothing about it
        // nor does it about the integer converted from its result (`(long)ceil(x)`)
        // and half of an address is a number
        let half = matches!(t, Ty::Bool) || matches!(t, Ty::Int(b) if *b < model.pointer);
        if hints
            .get(n)
            .is_some_and(|h| h != t && (is_float(t) || is_float(h) || half && proto::is_pointer(h)))
        {
            hints.remove(n);
        }
    }
    let coalesced = {
        let can =
            |n: &str| !folded.contains(n) && !results.contains_key(n) && !params.contains_key(n);
        // one variable has one stack slot, the one its names are kept by
        let same = |a: &str, b: &str| {
            local_ty.get(a) == local_ty.get(b)
                && hints.get(a) == hints.get(b)
                && slot_of.get(a) == slot_of.get(b)
        };
        crate::coalesce::coalesce(f, &cfg, &can, &same)
    };
    let mut s = S {
        f,
        o,
        index,
        uses,
        local_ty,
        phis,
        void_ret,
        params,
        vars: HashMap::new(),
        var_ty: vec![],
        next_var: 0,
        next_tmp: 0,
        deferred: HashMap::new(),
        pending: vec![],
        self_arity: arity_in(
            f,
            &ArityEnv {
                known: &|n| o.arity.get(n).copied(),
                passed_along: o.passed_along,
            },
        )
        .min(o.max_params.unwrap_or(usize::MAX)),
        min_loc: None,
        dloc: HashMap::new(),
        results,
        folded,
        slot_of,
        lists,
        hints,
        load_signs,
        model,
        slots: vec![],
        coalesced,
    };
    let body = Structurizer::new(cfg).run(&mut s, 0);
    // after `opt`, which hoists what follows an arm that jumps away
    let mut body = opt(body);
    crate::shortcircuit::merge(&mut body);
    crate::exits::settle(&mut body);
    crate::shortcircuit::merge(&mut body);
    remove_dead(&mut body);
    // labels nobody jumps to
    let mut targets: HashSet<String> = HashSet::new();
    for st in &body {
        st.walk(&mut |x| {
            if let Stmt::Goto(l) = x {
                targets.insert(l.clone());
            }
        });
    }
    prune_labels(&mut body, &targets);
    crate::loops::bottom_tests(&mut body);

    // variables that are really used
    let mut used: HashSet<String> = HashSet::new();
    for st in &body {
        st.walk(&mut |x| {
            used.extend(x.defines().cloned());
            x.each_expr_shallow(&mut |e| {
                e.walk(&mut |y| {
                    if let Expr::Var(v) = y {
                        used.insert(v.clone());
                    }
                });
            });
        });
    }
    // the lifter gives a function only the `double` / `float` parameters it takes, so they are
    // kept as they are; only the others are narrowed down to those used
    let nparams = last_used(f, |n| used.contains(&s.params[n]));
    // parameters that were kept in a slot (`mov [rbp-0x14], edi`)
    let mut slots = std::mem::take(&mut s.slots);
    let kept: Vec<&(String, Ty)> = f
        .params
        .iter()
        .enumerate()
        .filter(|(k, (_, t))| *k < nparams || is_float(t))
        .map(|(_, p)| p)
        .collect();
    for (n, _) in kept.iter().filter(|(_, t)| !is_float(t)) {
        if let Some(k) = s.slot_of.get(n) {
            slots.push((s.params[n].clone(), k.clone()));
        }
    }
    let params: Vec<(String, Ty)> = kept
        .iter()
        .map(|(n, t)| (s.params[n].clone(), s.hints.get(n).unwrap_or(t).clone()))
        .collect();
    let mut ret = if s.void_ret { Ty::Void } else { f.ret.clone() };
    if f.name == "main" && ret != Ty::Void {
        ret = Ty::Int(s.model.int);
    }
    let mut func = Function {
        name: ast_name(&f.name),
        ret,
        params: params.clone(),
        locals: s
            .var_ty
            .iter()
            .filter(|(n, _)| used.contains(n))
            .cloned()
            .collect(),
        slots: slots
            .into_iter()
            .filter(|(v, _)| used.contains(v) || params.iter().any(|(p, _)| p == v))
            .collect(),
        body,
        variadic: f.variadic,
        structs: vec![],
        reaches: Default::default(),
    };
    retype(&mut func, &s.model);
    drop_known_casts(&mut func);
    (func, targets)
}

/// SSA values that are one C variable: phis merge their incoming values, and a width change
/// (`trunc`, `zext`, `inttoptr`, a copy) keeps the variable.
struct Classes {
    id: HashMap<String, usize>,
    parent: Vec<usize>,
}

impl Classes {
    fn node(&mut self, n: &str) -> usize {
        if let Some(x) = self.id.get(n) {
            return *x;
        }
        let x = self.parent.len();
        self.parent.push(x);
        self.id.insert(n.to_string(), x);
        x
    }
    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            self.parent[x] = self.parent[self.parent[x]];
            x = self.parent[x];
        }
        x
    }
    fn unite(&mut self, a: &str, b: &str) {
        let (a, b) = (self.node(a), self.node(b));
        let (ra, rb) = (self.find(a), self.find(b));
        self.parent[rb] = ra;
    }
}

fn classes(f: &ir::Func) -> Classes {
    let mut c = Classes {
        id: HashMap::new(),
        parent: vec![],
    };
    for i in f.blocks.iter().flat_map(|b| &b.insts) {
        match &i.op {
            Op::Phi { incoming } => {
                if let Some(d) = i.dest.as_deref() {
                    for (v, _) in incoming {
                        if let Value::Local(n) = v {
                            c.unite(d, n);
                        }
                    }
                }
            }
            Op::Cast {
                v: Value::Local(n), ..
            }
            | Op::Copy(Value::Local(n)) => {
                if let Some(d) = i.dest.as_deref() {
                    c.unite(d, n);
                }
            }
            _ => {}
        }
    }
    c
}

/// Which stack slot each SSA value belongs to: the slot of the `dbg.value`s that mention it,
/// shared across the value's class (a loop variable and everything merged into it is one variable).
fn slot_classes(f: &ir::Func, c: &mut Classes) -> HashMap<String, String> {
    let mut tally: HashMap<usize, HashMap<&str, usize>> = HashMap::new();
    for i in f.blocks.iter().flat_map(|b| &b.insts) {
        if let Op::Dbg {
            var,
            v: Value::Local(n),
        } = &i.op
        {
            let x = c.node(n);
            let r = c.find(x);
            *tally.entry(r).or_default().entry(var).or_default() += 1;
        }
    }
    let best: HashMap<usize, &str> = tally
        .into_iter()
        .filter_map(|(r, t)| {
            t.into_iter()
                .max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(a.0)))
                .map(|(k, _)| (r, k))
        })
        .collect();
    let names: Vec<(String, usize)> = c.id.iter().map(|(n, x)| (n.clone(), *x)).collect();
    names
        .into_iter()
        .filter_map(|(n, x)| {
            let r = c.find(x);
            best.get(&r).map(|k| (n, k.to_string()))
        })
        .collect()
}

/// Whether an operation reads its `k`-th operand as signed (`Some(true)`) or unsigned.
fn sign_of(op: &Op, k: usize) -> Option<bool> {
    match op {
        Op::Icmp { pred, .. } if pred.starts_with('s') => Some(true),
        Op::Icmp { pred, .. } if pred.starts_with('u') => Some(false),
        Op::Bin { op, .. } => match op.as_str() {
            "sdiv" | "srem" => Some(true),
            "udiv" | "urem" => Some(false),
            "ashr" if k == 0 => Some(true),
            "lshr" if k == 0 => Some(false),
            _ => None,
        },
        Op::Cast { op, .. } if op == "sext" => Some(true),
        _ => None,
    }
}

/// What the code says about signs: the variables (classes) it only ever treats as unsigned,
/// and how each value loaded from memory is extended (`movsx` / `movzx`).
fn signedness(f: &ir::Func, c: &mut Classes) -> (HashSet<String>, HashMap<String, bool>) {
    let width: HashMap<&str, u32> = f
        .blocks
        .iter()
        .flat_map(|b| &b.insts)
        .filter(|i| matches!(i.op, Op::Load { .. }))
        .filter_map(|i| Some((i.dest.as_deref()?, i.ty.bits())))
        .collect();
    // class -> (seen as signed, seen as unsigned)
    let mut seen: HashMap<usize, (bool, bool)> = HashMap::new();
    let mut loads: HashMap<String, bool> = HashMap::new();
    let mut weak: HashSet<usize> = HashSet::new();
    let widths32: HashSet<&str> = f
        .params
        .iter()
        .map(|(n, t)| (n, t))
        .chain(
            f.blocks
                .iter()
                .flat_map(|b| &b.insts)
                .filter_map(|i| Some((i.dest.as_ref()?, &i.ty))),
        )
        .filter(|(_, t)| **t == Ty::Int(32))
        .map(|(n, _)| n.as_str())
        .collect();
    for i in f.blocks.iter().flat_map(|b| &b.insts) {
        for (k, v) in i.op.values().into_iter().enumerate() {
            let Value::Local(n) = v else { continue };
            let sign = sign_of(&i.op, k);
            // `movzx` says unsigned for a byte or a word; every 32-bit move zero-extends
            let zero_extended = matches!(&i.op, Op::Cast { op, .. } if op == "zext");
            if let Some(&bits) = width.get(n.as_str())
                && let Some(s) = sign.or((zero_extended && bits < 32).then_some(false))
            {
                *loads.entry(n.clone()).or_insert(s) |= s;
            }
            // a 32-bit value that is zero-extended is, unless something reads it as signed,
            // best an `unsigned int`: `(unsigned long)v` then says what `(unsigned long)(unsigned
            // int)v` does
            if zero_extended && i.opty == Ty::Int(32) {
                let x = c.node(n);
                weak.insert(c.find(x));
            }
            let Some(s) = sign else { continue };
            let x = c.node(n);
            let e = seen.entry(c.find(x)).or_default();
            if s {
                e.0 = true;
            } else {
                e.1 = true;
            }
        }
    }
    let names: Vec<(String, usize)> = c.id.iter().map(|(n, x)| (n.clone(), *x)).collect();
    let unsigned = names
        .into_iter()
        .filter(|(n, x)| {
            let r = c.find(*x);
            let e = seen.get(&r).copied().unwrap_or_default();
            e == (false, true) || (!e.0 && weak.contains(&r) && widths32.contains(n.as_str()))
        })
        .map(|(n, _)| n)
        .collect();
    (unsigned, loads)
}

/// How specific a type is as evidence about a variable: `char *` beats `void *` beats `size_t`.
fn rank(t: &Ty) -> u8 {
    match t {
        Ty::Other(s) if s.ends_with('*') => 3,
        t if proto::is_pointer(t) => 2,
        _ => 1,
    }
}

fn strip_const(t: &Ty) -> Ty {
    match t {
        Ty::Other(s) => Ty::Other(s.replace("const ", "")),
        t => t.clone(),
    }
}

/// C types of values, learned from the library functions they are passed to or come from
/// (`p = malloc(n)`, `strlen(s)`), spread over everything that is the same variable.
fn type_hints(
    f: &ir::Func,
    c: &mut Classes,
    model: &DataModel,
    positional: bool,
) -> HashMap<String, Ty> {
    let mut best: HashMap<usize, Ty> = HashMap::new();
    let mut note = |c: &mut Classes, n: &str, t: Ty| {
        let x = c.node(n);
        let r = c.find(x);
        let t = strip_const(&t);
        match best.get(&r) {
            Some(old) if rank(old) >= rank(&t) => {}
            _ => {
                best.insert(r, t);
            }
        }
    };
    if f.name == "main" {
        for (k, (n, _)) in f.params.iter().enumerate().take(3) {
            let t = if k == 0 {
                Ty::Int(model.int)
            } else {
                Ty::Other("char **".into())
            };
            note(c, n, t);
        }
    }
    for i in f.blocks.iter().flat_map(|b| &b.insts) {
        let Op::Call {
            callee: Value::Global(name),
            args,
        } = &i.op
        else {
            continue;
        };
        let Some(p) = proto::lookup(name, model) else {
            continue;
        };
        if let Some(d) = i.dest.as_deref()
            && p.ret != Ty::Void
        {
            note(c, d, p.ret.clone());
        }
        // the floating-point arguments come after the others, unless each has its position; the IR
        // says their types
        let params = p.params.iter().filter(|t| positional || !is_float(t));
        for (a, t) in args.iter().zip(params) {
            if let Value::Local(n) = a
                && !is_float(t)
                && (proto::is_pointer(t) || matches!(t, Ty::Other(_)))
            {
                note(c, n, t.clone());
            }
        }
    }
    let names: Vec<(String, usize)> = c.id.iter().map(|(n, x)| (n.clone(), *x)).collect();
    names
        .into_iter()
        .filter_map(|(n, x)| {
            let r = c.find(x);
            best.get(&r).map(|t| (n, t.clone()))
        })
        .collect()
}

/// The identifier used for a symbol in the decompiler AST.
pub fn ast_name(n: &str) -> String {
    n.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

// ---------------------------------------------------------------- statement-level cleanups

fn terminates(b: &[Stmt]) -> bool {
    b.last().is_some_and(Stmt::is_terminator)
}

/// Does `e` call something that may do more than give a value?
fn calls(e: &Expr) -> bool {
    let mut found = false;
    e.walk(&mut |x| {
        found |= matches!(x, Expr::ObjcMessage { .. })
            || (matches!(x, Expr::Call { .. }) && !x.is_result_of() && !x.is_pure_call());
    });
    found
}

pub fn negate(e: Expr) -> Expr {
    match e {
        Expr::Bin(op, a, b) if op.negated().is_some() => Expr::Bin(op.negated().unwrap(), a, b),
        Expr::Un(UnOp::LNot, x) => *x,
        Expr::Bool(b) => Expr::Bool(!b),
        e => Expr::Un(UnOp::LNot, Box::new(e)),
    }
}

/// How many `!` more than now the negation of `e` needs, each test negated by itself.
fn nots(e: &Expr) -> i32 {
    match e {
        Expr::Bin(BinOp::LAnd | BinOp::LOr, a, b) => nots(a) + nots(b),
        Expr::Bin(op, ..) if op.negated().is_some() => 0,
        Expr::Un(UnOp::LNot, _) => -1,
        Expr::Bool(_) => 0,
        _ => 1,
    }
}

fn spread(e: Expr) -> Expr {
    match e {
        Expr::Bin(op @ (BinOp::LAnd | BinOp::LOr), a, b) => {
            let other = if op == BinOp::LAnd {
                BinOp::LOr
            } else {
                BinOp::LAnd
            };
            Expr::Bin(other, Box::new(spread(*a)), Box::new(spread(*b)))
        }
        e => negate(e),
    }
}

/// `!(a == 0 || b)` as `a != 0 && !b`, where that takes no more `!`.
pub(crate) fn push_nots(e: &mut Expr) {
    e.walk_mut(&mut |x| {
        if let Expr::Un(UnOp::LNot, inner) = x
            && matches!(**inner, Expr::Bin(BinOp::LAnd | BinOp::LOr, ..))
            && nots(inner) <= 1
        {
            *x = spread(std::mem::replace(inner, Expr::Undef));
        }
    });
}

fn strip_tail_continue(b: &mut Vec<Stmt>) {
    match b.last_mut() {
        Some(Stmt::Continue) => {
            b.pop();
        }
        Some(Stmt::If { then, els, .. }) => {
            strip_tail_continue(then);
            strip_tail_continue(els);
        }
        _ => {}
    }
}

/// `continue` that targets the enclosing loop (nested loops own theirs).
fn has_continue(b: &[Stmt]) -> bool {
    b.iter().any(|s| match s {
        Stmt::Continue => true,
        Stmt::If { then, els, .. } => has_continue(then) || has_continue(els),
        Stmt::Switch { cases, .. } => cases.iter().any(|c| has_continue(&c.body)),
        Stmt::Try {
            body,
            catches,
            finally,
        } => {
            has_continue(body)
                || catches.iter().any(|c| has_continue(&c.body))
                || has_continue(finally)
        }
        Stmt::Synchronized { body, .. } => has_continue(body),
        _ => false,
    })
}

/// Location markers: only the last of a run counts, and none may end a block.
fn clean_locs(b: Vec<Stmt>) -> Vec<Stmt> {
    let mut out: Vec<Stmt> = vec![];
    for s in b {
        if matches!(s, Stmt::Loc(_)) && matches!(out.last(), Some(Stmt::Loc(_))) {
            out.pop();
        }
        out.push(s);
    }
    while matches!(out.last(), Some(Stmt::Loc(_))) {
        out.pop();
    }
    out
}

/// Turn the raw control structure into the usual `while`, `else if`, ... forms.
pub fn opt(body: Vec<Stmt>) -> Vec<Stmt> {
    let mut out = vec![];
    for s in clean_locs(body) {
        match s {
            Stmt::If { cond, then, els } => {
                let (mut cond, mut then, mut els) = (cond, opt(then), opt(els));
                if (then.is_empty() && !els.is_empty())
                    || (terminates(&els) && !terminates(&then) && !then.is_empty())
                {
                    std::mem::swap(&mut then, &mut els);
                    cond = negate(cond);
                }
                if then.is_empty() && els.is_empty() {
                    if cond.has_effect() {
                        out.push(Stmt::Expr(cond));
                    }
                } else if terminates(&then) && !els.is_empty() {
                    out.push(Stmt::If {
                        cond,
                        then,
                        els: vec![],
                    });
                    out.extend(els);
                } else {
                    out.push(Stmt::If { cond, then, els });
                }
            }
            Stmt::Loop(mut b) => {
                strip_tail_continue(&mut b);
                let mut b = opt(b);
                // a marker in front of the test belongs to the loop statement
                let lead = if matches!(b.first(), Some(Stmt::Loc(_))) && b.len() > 1 {
                    Some(b.remove(0))
                } else {
                    None
                };
                let is_break_if = |s: Option<&Stmt>| matches!(s, Some(Stmt::If { then, els, .. }) if els.is_empty() && *then == [Stmt::Break]);
                // while (c) { ... }: the test comes first
                if is_break_if(b.first()) {
                    let Stmt::If { cond, .. } = b.remove(0) else {
                        unreachable!()
                    };
                    out.extend(lead);
                    out.push(Stmt::While {
                        cond: negate(cond),
                        body: b,
                    });
                    continue;
                }
                // do { ... } while (c): the test comes last and nothing continues early
                if is_break_if(b.last()) && !has_continue(&b[..b.len() - 1]) {
                    let Some(Stmt::If { cond, .. }) = b.pop() else {
                        unreachable!()
                    };
                    let tail = if matches!(b.last(), Some(Stmt::Loc(_))) {
                        b.pop()
                    } else {
                        None
                    };
                    out.extend(lead);
                    out.push(Stmt::DoWhile {
                        body: b,
                        cond: negate(cond),
                    });
                    out.extend(tail);
                    continue;
                }
                if let Some(l) = lead {
                    b.insert(0, l);
                }
                out.push(Stmt::Loop(b));
            }
            Stmt::Switch { value, cases } => out.push(Stmt::Switch {
                value,
                cases: cases
                    .into_iter()
                    .map(|c| Case {
                        body: opt(c.body),
                        ..c
                    })
                    .collect(),
            }),
            mut s @ (Stmt::Try { .. } | Stmt::Synchronized { .. }) => {
                for b in s.blocks_mut() {
                    *b = opt(std::mem::take(b));
                }
                out.push(s);
            }
            s => out.push(s),
        }
    }
    out
}

/// Drop assignments to variables nobody reads (left over from phi copies).
pub(crate) fn remove_dead(body: &mut Vec<Stmt>) {
    loop {
        let mut read: HashSet<String> = HashSet::new();
        for st in body.iter() {
            st.walk(&mut |x| {
                x.each_expr_shallow(&mut |e| {
                    e.walk(&mut |y| {
                        if let Expr::Var(v) = y {
                            read.insert(v.clone());
                        }
                    });
                });
            });
        }
        let mut changed = false;
        drop_assigns(body, &read, &mut changed);
        if !changed {
            return;
        }
    }
}

fn drop_assigns(b: &mut Vec<Stmt>, read: &HashSet<String>, changed: &mut bool) {
    let old = std::mem::take(b);
    for s in old {
        match s {
            Stmt::Assign(v, e) if !read.contains(&v) => {
                *changed = true;
                // a read whose value nobody uses (the table entry of a jump that became a
                // `switch`) is not worth a statement; a call is kept for what it does
                if e.has_call() {
                    b.push(Stmt::Expr(e));
                } else if matches!(b.last(), Some(Stmt::Loc(_))) {
                    b.pop();
                }
            }
            Stmt::Results(mut v, e) => {
                for n in v.iter_mut().filter(|n| *n != "_" && !read.contains(*n)) {
                    *n = "_".into();
                    *changed = true;
                }
                while v.len() > 1 && v.last().is_some_and(|n| n == "_") {
                    v.pop();
                    *changed = true;
                }
                // nothing but the first result left: an ordinary assignment, or just the call
                if v.len() > 1 {
                    b.push(Stmt::Results(v, e));
                } else if v[0] != "_" {
                    b.push(Stmt::Assign(v.swap_remove(0), e));
                } else {
                    b.push(Stmt::Expr(e));
                }
            }
            Stmt::If {
                cond,
                mut then,
                mut els,
            } => {
                drop_assigns(&mut then, read, changed);
                drop_assigns(&mut els, read, changed);
                b.push(Stmt::If { cond, then, els });
            }
            Stmt::While { cond, mut body } => {
                drop_assigns(&mut body, read, changed);
                b.push(Stmt::While { cond, body });
            }
            Stmt::DoWhile { mut body, cond } => {
                drop_assigns(&mut body, read, changed);
                b.push(Stmt::DoWhile { body, cond });
            }
            Stmt::Loop(mut body) => {
                drop_assigns(&mut body, read, changed);
                b.push(Stmt::Loop(body));
            }
            Stmt::Expr(e) if e.is_result_of() => *changed = true,
            Stmt::Switch { value, mut cases } => {
                for c in &mut cases {
                    drop_assigns(&mut c.body, read, changed);
                }
                b.push(Stmt::Switch { value, cases });
            }
            s => b.push(s),
        }
    }
    *b = clean_locs(std::mem::take(b));
}

/// Remove the labels that no `goto` leads to.
pub fn prune_labels(b: &mut Vec<Stmt>, used: &HashSet<String>) {
    b.retain(|s| !matches!(s, Stmt::Label(l) if !used.contains(l)));
    for s in b.iter_mut() {
        match s {
            Stmt::If { then, els, .. } => {
                prune_labels(then, used);
                prune_labels(els, used);
            }
            Stmt::While { body, .. } | Stmt::DoWhile { body, .. } | Stmt::Loop(body) => {
                prune_labels(body, used);
            }
            Stmt::Switch { cases, .. } => {
                cases
                    .iter_mut()
                    .for_each(|c| prune_labels(&mut c.body, used));
                // a default that cannot be reached (the range was checked before a jump table)
                // says nothing to the reader
                cases.retain(|c| {
                    !(c.default && c.values.is_empty() && c.body == [Stmt::Unreachable])
                });
            }
            s @ (Stmt::Try { .. } | Stmt::Synchronized { .. }) => {
                s.blocks_mut()
                    .into_iter()
                    .for_each(|b| prune_labels(b, used));
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------- expressions

fn as_unsigned(e: Expr, bits: u32) -> Expr {
    match e {
        Expr::Int(v) if v >= 0 => Expr::Int(v),
        Expr::Int(v) => Expr::Int(v & ((1i128 << bits.min(100)) - 1)),
        Expr::Cast {
            signed: false,
            ty: Ty::Int(b),
            e,
        } if b == bits => Expr::Cast {
            ty: Ty::Int(b),
            signed: false,
            e,
        },
        Expr::Cast {
            ty: Ty::Int(b), e, ..
        } if b == bits => Expr::Cast {
            ty: Ty::Int(b),
            signed: false,
            e,
        },
        e => Expr::Cast {
            ty: Ty::Int(bits),
            signed: false,
            e: Box::new(e),
        },
    }
}

/// The operand of a signed operation on 8 or 16 bits. C does it on an `int`, which has to get the
/// sign of the value: that of `(unsigned char)x`, or of a sum, is another one.
fn as_signed(e: Expr, bits: u32) -> Expr {
    let e = match e {
        e if !matches!(bits, 8 | 16) || matches!(e, Expr::Int(_)) => return e,
        Expr::Cast { ty, e, .. } if ty == Ty::Int(bits) => e,
        e => Box::new(e),
    };
    Expr::Cast {
        ty: Ty::Int(bits),
        signed: true,
        e,
    }
}

/// An operand of `==` on 8 or 16 bits: C does arithmetic on an `int`, which keeps the carry.
fn cut_to(e: Expr, bits: u32) -> Expr {
    let more = match &e {
        Expr::Bin(op, ..) => matches!(
            op,
            BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Shl | BinOp::Xor | BinOp::Or
        ),
        Expr::Un(op, _) => matches!(op, UnOp::Neg | UnOp::Not),
        _ => false,
    };
    if more && matches!(bits, 8 | 16) {
        as_unsigned(e, bits)
    } else {
        e
    }
}

/// `a == b` where both are of 8 or 16 bits compares the `int`s that C makes of them, so both have
/// to be signed or unsigned.
fn same_signs(e: &mut Expr, vars: &HashMap<String, Ty>) {
    let Expr::Bin(BinOp::Eq | BinOp::Ne, a, b) = e else {
        return;
    };
    let small = |e: &Expr| c_type(e, vars).filter(|(n, _)| matches!(n, 8 | 16));
    let read = |e: &mut Expr, bits: u32, signed: bool| match e {
        Expr::Cast { ty, signed: s, .. } if *ty == Ty::Int(bits) => *s = signed,
        e => {
            *e = Expr::Cast {
                ty: Ty::Int(bits),
                signed,
                e: Box::new(std::mem::replace(e, Expr::Undef)),
            }
        }
    };
    match (small(a), small(b), &mut **a, &mut **b) {
        (Some((n, signed)), _, _, Expr::Int(v)) | (_, Some((n, signed)), Expr::Int(v), _) => {
            let own = *v & ((1 << n) - 1);
            *v = if signed && own >> (n - 1) != 0 {
                own - (1 << n)
            } else {
                own
            };
        }
        (Some((n, s)), Some((m, t)), a, b) if n == m && s != t => {
            if matches!(b, Expr::Cast { .. }) {
                read(b, n, s);
            } else {
                read(a, n, t);
            }
        }
        _ => {}
    }
}

/// The value shifted, as wide as the shift: in C a constant is an `int`, and so is
/// `1 << n` (wrong from `n` = 31 on, where the code shifts 64 bits).
fn shifted(a: Expr, bits: u32, signed: bool) -> Expr {
    match a {
        Expr::Int(_) if bits > 32 => Expr::Cast {
            ty: Ty::Int(bits),
            signed,
            e: Box::new(a),
        },
        a => a,
    }
}

/// Does C compute `e` in 32 bits or less, whatever the width of the value it stands for?
fn narrow(e: &Expr) -> bool {
    match e {
        Expr::Cast {
            ty: Ty::Int(b) | Ty::UInt(b),
            ..
        } => *b <= 32,
        Expr::Int(v) => i32::try_from(*v).is_ok(),
        Expr::Bin(op, a, b) => match op {
            BinOp::Add
            | BinOp::Sub
            | BinOp::Mul
            | BinOp::And
            | BinOp::Or
            | BinOp::Xor
            | BinOp::SDiv
            | BinOp::UDiv
            | BinOp::SRem
            | BinOp::URem => narrow(a) && narrow(b),
            BinOp::Shl | BinOp::LShr | BinOp::AShr => narrow(a),
            _ => false,
        },
        Expr::Un(UnOp::Neg | UnOp::Not, a) => narrow(a),
        _ => false,
    }
}

/// An operand of an operation of more than 32 bits whose operands C would take for narrower
/// ones: `(unsigned int)a * (unsigned int)b` loses the high half.
fn widened(e: Expr, bits: u32) -> Expr {
    Expr::Cast {
        ty: Ty::Int(bits),
        signed: false,
        e: Box::new(e),
    }
}

/// A multiplication by `k` that may go past what a signed number holds, which C leaves undefined
/// for one: the constants of hashes and of divisions.
fn wraps(k: i128, bits: u32, extended: bool) -> bool {
    let least = bits / 2 - u32::from(!extended);
    matches!(bits, 32 | 64) && k.unsigned_abs() >= 1 << least
}

/// A signed number of half the bits or less.
fn is_extended(e: &Expr) -> bool {
    matches!(e, Expr::Cast { signed: true, e, .. } if matches!(**e, Expr::Cast { signed: true, .. }))
}

fn bin(op: &str, ty: &Ty, a: Expr, b: Expr) -> Expr {
    use BinOp as B;
    let bits = ty.bits();
    let boolean = *ty == Ty::Bool;
    let integer = matches!(ty, Ty::Int(_)) && bits > 32;
    let constant = |e: &Expr| matches!(e, Expr::Int(_));
    let (a, b) = match op {
        "add" | "sub" | "mul"
            if integer && narrow(&a) && narrow(&b) && !(constant(&a) && constant(&b)) =>
        {
            if constant(&a) {
                (a, widened(b, bits))
            } else {
                (widened(a, bits), b)
            }
        }
        // (a function may return an `int`)
        "shl" if integer && (narrow(&a) || matches!(a, Expr::Call { .. })) && !constant(&a) => {
            (widened(a, bits), b)
        }
        "xor" if integer && b == Expr::Int(-1) && narrow(&a) => (widened(a, bits), b),
        _ => (a, b),
    };
    match op {
        "add" => match b {
            Expr::Int(v) if v < 0 => Expr::bin(B::Sub, a, Expr::Int(-v)),
            b => Expr::bin(B::Add, a, b),
        },
        "sub" if a == Expr::Int(0) => Expr::Un(UnOp::Neg, Box::new(b)),
        "sub" => Expr::bin(B::Sub, a, b),
        "mul" => match b {
            Expr::Int(k) if wraps(k, bits, is_extended(&a)) => {
                Expr::bin(B::Mul, as_unsigned(a, bits), b)
            }
            b => Expr::bin(B::Mul, a, b),
        },
        "sdiv" => Expr::bin(B::SDiv, as_signed(a, bits), as_signed(b, bits)),
        "fdiv" => Expr::bin(B::SDiv, a, b),
        "srem" => Expr::bin(B::SRem, as_signed(a, bits), as_signed(b, bits)),
        "frem" => Expr::Call {
            callee: Box::new(Expr::Global(
                match ty {
                    Ty::Other(t) if t == "float" => "fmodf",
                    Ty::Other(t) if t == "x86_fp80" || t == "fp128" => "fmodl",
                    _ => "fmod",
                }
                .into(),
            )),
            args: vec![a, b],
        },
        "fadd" => Expr::bin(B::Add, a, b),
        // `fneg` (`0.0 - x` would lose the sign of zero)
        "fsub" if matches!(&a, Expr::Un(UnOp::Neg, z) if **z == Expr::Name("0.0".into())) => {
            Expr::Un(UnOp::Neg, Box::new(b))
        }
        "fsub" => Expr::bin(B::Sub, a, b),
        "fmul" => Expr::bin(B::Mul, a, b),
        "udiv" => Expr::bin(B::UDiv, as_unsigned(a, bits), as_unsigned(b, bits)),
        "urem" => Expr::bin(B::URem, as_unsigned(a, bits), as_unsigned(b, bits)),
        "shl" => Expr::bin(B::Shl, shifted(a, bits, true), b),
        // `(x << 32) >> 32` is a sign extension of the low 32 bits
        "ashr" => match (a, &b) {
            (Expr::Bin(B::Shl, x, k), Expr::Int(n))
                if *k == Expr::Int(*n) && matches!(i128::from(bits) - n, 8 | 16 | 32) =>
            {
                Expr::Cast {
                    ty: Ty::Int(bits - *n as u32),
                    signed: true,
                    e: x,
                }
            }
            (a, _) => Expr::bin(B::AShr, shifted(as_signed(a, bits), bits, true), b),
        },
        "lshr" => Expr::bin(B::LShr, shifted(as_unsigned(a, bits), bits, false), b),
        "and" if boolean => Expr::bin(B::LAnd, a, b),
        "and" => match b {
            // register zero-extension: `(x + 0xffffffff) & 0xffffffff` is `(uint32_t)(x - 1)`
            Expr::Int(m @ (0xff | 0xffff | 0xffff_ffff)) if bits > m.count_ones() => {
                let w = m.count_ones();
                let a = match a {
                    Expr::Bin(B::Add, x, c) if matches!(*c, Expr::Int(k) if k > m - 0x10000 && k <= m) =>
                    {
                        let Expr::Int(k) = *c else { unreachable!() };
                        Expr::bin(B::Sub, *x, Expr::Int(m + 1 - k))
                    }
                    a => a,
                };
                Expr::Cast {
                    ty: Ty::Int(w),
                    signed: false,
                    e: Box::new(a),
                }
            }
            b => Expr::bin(B::And, a, b),
        },
        "or" if boolean => Expr::bin(B::LOr, a, b),
        "or" => Expr::bin(B::Or, a, b),
        "xor" if boolean && b == Expr::Bool(true) => negate(a),
        "xor" if b == Expr::Int(-1) => Expr::Un(UnOp::Not, Box::new(a)),
        "xor" => Expr::bin(B::Xor, a, b),
        _ => Expr::Raw(op.to_string()),
    }
}

fn icmp(pred: &str, ty: &Ty, a: Expr, b: Expr) -> Expr {
    use BinOp as B;
    let bits = ty.bits();
    let op = match pred {
        "eq" => B::Eq,
        "ne" => B::Ne,
        "slt" => B::SLt,
        "sle" => B::SLe,
        "sgt" => B::SGt,
        "sge" => B::SGe,
        "ult" => B::ULt,
        "ule" => B::ULe,
        "ugt" => B::UGt,
        "uge" => B::UGe,
        _ => return Expr::Raw(format!("icmp {pred}")),
    };
    if *ty == Ty::Bool {
        match (op, &b) {
            (B::Eq, Expr::Bool(true)) | (B::Ne, Expr::Bool(false)) => return a,
            (B::Eq, Expr::Bool(false)) | (B::Ne, Expr::Bool(true)) => return negate(a),
            _ => {}
        }
    }
    if matches!(op, B::ULt | B::ULe | B::UGt | B::UGe) {
        return Expr::bin(op, as_unsigned(a, bits), as_unsigned(b, bits));
    }
    if matches!(op, B::SLt | B::SLe | B::SGt | B::SGe) {
        return Expr::bin(op, as_signed(a, bits), as_signed(b, bits));
    }
    Expr::bin(op, cut_to(a, bits), cut_to(b, bits))
}

fn fcmp(pred: &str, a: Expr, b: Expr) -> Expr {
    use BinOp as B;
    match pred {
        "oeq" | "ueq" => Expr::bin(B::Eq, a, b),
        "one" | "une" => Expr::bin(B::Ne, a, b),
        "olt" => Expr::bin(B::FLt, a, b),
        "ole" => Expr::bin(B::FLe, a, b),
        "ogt" => Expr::bin(B::FGt, a, b),
        "oge" => Expr::bin(B::FGe, a, b),
        // true for NaN, which `<` never is
        "ult" | "ule" | "ugt" | "uge" => {
            let op = match pred {
                "ult" => B::FGe,
                "ule" => B::FGt,
                "ugt" => B::FLe,
                _ => B::FLt,
            };
            Expr::Un(UnOp::LNot, Box::new(Expr::bin(op, a, b)))
        }
        "ord" => Expr::Un(UnOp::LNot, Box::new(fcmp("uno", a, b))),
        "uno" => {
            // one of them says nothing: `x != x`, or a comparison with a constant
            let known = |e: &Expr| matches!(e, Expr::Name(n) if n != "NAN");
            let (name, args) = if a == b || known(&b) {
                ("isnan", vec![a])
            } else if known(&a) {
                ("isnan", vec![b])
            } else {
                ("isunordered", vec![a, b])
            };
            Expr::Call {
                callee: Box::new(Expr::Global(name.into())),
                args,
            }
        }
        "true" => Expr::Bool(true),
        "false" => Expr::Bool(false),
        _ => Expr::Raw(format!("fcmp {pred}")),
    }
}

fn cast(op: &str, from: &Ty, to: &Ty, e: Expr) -> Expr {
    match op {
        "zext" if *from == Ty::Bool => e,
        "sext" if *from == Ty::Bool => Expr::Un(
            UnOp::Neg,
            Box::new(Expr::Cast {
                ty: to.clone(),
                signed: true,
                e: Box::new(e),
            }),
        ),
        "zext" | "sext" => extend(op == "sext", from, to, e),
        "fptoui" | "uitofp" => Expr::Cast {
            ty: to.clone(),
            signed: false,
            e: Box::new(e),
        },
        "fpext" | "fptrunc" | "fptosi" | "sitofp" => Expr::Cast {
            ty: to.clone(),
            signed: true,
            e: Box::new(e),
        },
        "trunc" if *to == Ty::Bool => Expr::bin(BinOp::And, e, Expr::Int(1)),
        "trunc" => Expr::Cast {
            ty: to.clone(),
            signed: to.bits() >= 32,
            e: Box::new(e),
        },
        // the same bits read as another type: a C cast would convert the value
        "bitcast" => match reinterpret(from, to) {
            Some(name) => Expr::Call {
                callee: Box::new(Expr::Global(name.into())),
                args: vec![e],
            },
            None => e,
        },
        _ => e,
    }
}

/// The `double` whose bits an integer argument carries: `x` for `f64_to_bits_i64(x)`.
fn double_from_bits(e: Expr) -> Expr {
    match e {
        Expr::Call { callee, mut args }
            if args.len() == 1 && matches!(&*callee, Expr::Global(g) if g == "f64_to_bits_i64") =>
        {
            args.remove(0)
        }
        e => Expr::Call {
            callee: Box::new(Expr::Global("bits_to_f64_i64".into())),
            args: vec![e],
        },
    }
}

/// The helper that reads the bits of an integer as a floating-point number or back
/// (defined by [`crate::unit`]).
fn reinterpret(from: &Ty, to: &Ty) -> Option<&'static str> {
    let float = |t: &Ty| matches!(t, Ty::Other(s) if s == "double" || s == "float");
    let int = |t: &Ty| matches!(t, Ty::Int(_) | Ty::UInt(_));
    match (from.bits(), to.bits()) {
        (64, 64) if int(from) && float(to) => Some("bits_to_f64_i64"),
        (64, 64) if float(from) && int(to) => Some("f64_to_bits_i64"),
        (32, 32) if int(from) && float(to) => Some("bits_to_f32_i32"),
        (32, 32) if float(from) && int(to) => Some("f32_to_bits_i32"),
        _ => None,
    }
}

/// `zext` / `sext`. C extends by the type of the value, which need not be what the
/// instruction extends from: a `signed char` variable that is zero-extended has to
/// be an `unsigned char` first. [`drop_known_casts`] removes the casts that turn
/// out to say nothing.
fn extend(signed: bool, from: &Ty, to: &Ty, e: Expr) -> Expr {
    let e = match from.bits() {
        8 | 16 | 32 | 64 => Expr::Cast {
            ty: from.clone(),
            signed,
            e: Box::new(e),
        },
        // C has no type of this width
        n if !signed && n < 64 => Expr::bin(BinOp::And, e, Expr::Int((1i128 << n) - 1)),
        _ => e,
    };
    Expr::Cast {
        ty: to.clone(),
        signed,
        e: Box::new(e),
    }
}

/// The C type of an integer expression as `(width, signed)`, where it is evident.
fn c_type(e: &Expr, vars: &HashMap<String, Ty>) -> Option<(u32, bool)> {
    let of = |t: &Ty, signed: bool| match t {
        Ty::Int(b) => Some((*b, signed)),
        Ty::UInt(b) => Some((*b, false)),
        _ => None,
    };
    // arithmetic is done in `int` at least
    let promoted =
        |e: &Expr| c_type(e, vars).map(|(b, s)| if b < 32 { (32, true) } else { (b, s) });
    match e {
        Expr::Var(v) => of(vars.get(v)?, true),
        Expr::Cast { ty, signed, .. } | Expr::Deref { ty, signed, .. } => of(ty, *signed),
        Expr::Int(v) if i32::try_from(*v).is_ok() => Some((32, true)),
        Expr::Bin(op, a, b) => match op {
            BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::And | BinOp::Or | BinOp::Xor => {
                let (a, b) = (promoted(a)?, promoted(b)?);
                // the wider type wins; of one width, the unsigned one
                Some(match a.0.cmp(&b.0) {
                    std::cmp::Ordering::Greater => a,
                    std::cmp::Ordering::Less => b,
                    std::cmp::Ordering::Equal => (a.0, a.1 && b.1),
                })
            }
            BinOp::Shl | BinOp::AShr | BinOp::LShr => promoted(a),
            _ => None,
        },
        _ => None,
    }
}

/// Remove casts of a value to a type that holds every value it can have anyway, where
/// another cast follows.
fn drop_known_casts(f: &mut Function) {
    let vars: HashMap<String, Ty> = f.params.iter().chain(&f.locals).cloned().collect();
    let mut rewrite = |e: &mut Expr| {
        same_signs(e, &vars);
        let Expr::Cast { e: outer, .. } = e else {
            return;
        };
        while let Expr::Cast {
            ty: Ty::Int(n),
            signed,
            e: x,
        } = &**outer
        {
            let holds = c_type(x, &vars).is_some_and(|(b, s)| {
                (b == *n && s == *signed) || (b < *n && (s == *signed || !s))
            });
            if !holds {
                break;
            }
            **outer = (**x).clone();
        }
    };
    for st in &mut f.body {
        st.each_expr_mut(&mut |e| e.walk_mut(&mut rewrite));
    }
    drop_assigned_casts(&mut f.body, &vars);
}

/// Where a value is assigned or stored, C converts it to the type of the target by itself:
/// `v = (unsigned long)n;` says no more than `v = n;` when `v` is an `unsigned long` and `n`
/// another integer that is not wider.
fn drop_assigned_casts(body: &mut [Stmt], vars: &HashMap<String, Ty>) {
    for s in body.iter_mut() {
        let (bits, val) = match s {
            Stmt::Assign(v, val) => (vars.get(v).map(Ty::bits), val),
            Stmt::Store { ty, val, .. } => (Some(ty.bits()), val),
            _ => {
                for b in s.blocks_mut() {
                    drop_assigned_casts(b, vars);
                }
                continue;
            }
        };
        if let Expr::Cast { ty, e: inner, .. } = val
            && matches!(ty, Ty::Int(_) | Ty::UInt(_))
            && Some(ty.bits()) == bits
            && c_type(inner, vars).is_some_and(|(b, _)| b <= ty.bits())
        {
            let inner = std::mem::replace(&mut **inner, Expr::Int(0));
            *val = inner;
        }
    }
}

/// The address a value of the IR stands for: a number, or a global named after its address.
pub fn address(v: &Value) -> Option<u64> {
    match v {
        Value::Int(n) => u64::try_from(*n).ok(),
        Value::Global(g) => u64::from_str_radix(g.strip_prefix("g_")?, 16).ok(),
        _ => None,
    }
}

/// printf-like functions: (name, index of the format, argument indices to drop, plain name)
const PRINTF: &[(&str, usize, &[usize], &str)] = &[
    ("printf", 0, &[], "printf"),
    ("__printf_chk", 1, &[0], "printf"),
    ("fprintf", 1, &[], "fprintf"),
    ("__fprintf_chk", 2, &[1], "fprintf"),
    ("dprintf", 1, &[], "dprintf"),
    ("sprintf", 1, &[], "sprintf"),
    ("__sprintf_chk", 3, &[1, 2], "sprintf"),
    ("snprintf", 2, &[], "snprintf"),
    ("__snprintf_chk", 4, &[2, 3], "snprintf"),
];

fn known_arity(n: &str) -> Option<usize> {
    Some(match n {
        "abort"
        | "__errno_location"
        | "rand"
        | "getpid"
        | "getuid"
        | "geteuid"
        | "fork"
        | "__stack_chk_fail"
        | "__cxa_finalize_dummy" => 0,
        "puts" | "putchar" | "strlen" | "malloc" | "free" | "exit" | "_exit" | "atoi" | "atol"
        | "fclose" | "getenv" | "sleep" | "usleep" | "close" | "abs" | "srand" | "time"
        | "toupper" | "tolower" | "isdigit" | "isalpha" | "fflush" => 1,
        "strcmp" | "strcpy" | "strcat" | "strchr" | "strrchr" | "strstr" | "fopen" | "fputs"
        | "calloc" | "realloc" | "open" | "strcasecmp" | "access" => 2,
        "strncmp" | "strncpy" | "memcpy" | "memmove" | "memset" | "memcmp" | "read" | "write"
        | "fgets" | "strncat" | "lseek" => 3,
        "fread" | "fwrite" | "qsort" | "bsearch_dummy" => 4,
        _ => return None,
    })
}

/// Where the format of a function like `printf` is.
pub(crate) fn format_of(name: &str) -> Option<usize> {
    PRINTF.iter().find(|p| p.0 == name).map(|p| p.1)
}

/// Takes the next argument out of `floats` that is a `long double`, or is none.
fn next_float(floats: &mut Vec<FloatArg>, long: bool) -> Option<Expr> {
    let k = floats.iter().position(|f| f.long == long)?;
    Some(floats.remove(k).e)
}

/// An argument a conversion of a `printf` format takes.
#[derive(Clone, Copy)]
pub(crate) struct Conversion {
    /// a floating-point one (`%f`, `%g`, ...)
    pub float: bool,
    /// a `long double` (`%Lf`)
    pub long: bool,
    /// an `int` or less (`%d`, `%x`, `%c`, and the `*` of a width)
    pub int: bool,
    /// a string (`%s`)
    pub text: bool,
}

/// The arguments the conversions of a `printf` format take, in order.
pub(crate) fn conversions(fmt: &str) -> Vec<Conversion> {
    let b = fmt.as_bytes();
    let (mut out, mut i) = (vec![], 0);
    while i < b.len() {
        if b[i] == b'%' {
            if b.get(i + 1) == Some(&b'%') {
                i += 2;
                continue;
            }
            let mut j = i + 1;
            // flags, width and precision, with a `*` taking an argument of its own
            while j < b.len() && !b[j].is_ascii_alphabetic() {
                if b[j] == b'*' {
                    out.push(Conversion {
                        float: false,
                        long: false,
                        int: true,
                        text: false,
                    });
                }
                j += 1;
            }
            // length modifiers
            let from = j;
            while j < b.len() && b"hlLqjzt".contains(&b[j]) {
                j += 1;
            }
            let of = |kinds: &[u8]| b.get(j).is_some_and(|c| kinds.contains(c));
            out.push(Conversion {
                float: of(b"fFeEgGaA"),
                long: b[from..j].contains(&b'L'),
                int: of(b"diouxXc") && b[from..j].iter().all(|c| *c == b'h'),
                text: from == j && of(b"s"),
            });
            i = j;
        }
        i += 1;
    }
    out
}

/// The helpers GCC calls for atomic operations of AArch64 (`-moutline-atomics`):
/// `__aarch64_ldadd4_acq_rel(v, p)` is `atomic_fetch_add_i32(p, v)`.
fn outline_atomic(n: &str, args: &mut Vec<Expr>) -> Option<String> {
    let rest = n.strip_prefix("__aarch64_")?;
    let at = rest.find(|c: char| c.is_ascii_digit())?;
    let (op, rest) = rest.split_at(at);
    let (bytes, order) = rest.split_once('_')?;
    let bits = bytes.parse::<u32>().ok().filter(|b| *b <= 8)? * 8;
    if !matches!(order, "relax" | "acq" | "rel" | "acq_rel" | "sync") {
        return None;
    }
    let op = match op {
        "cas" => "compare_exchange",
        "swp" => "exchange",
        "ldadd" => "fetch_add",
        "ldclr" => "fetch_and",
        "ldeor" => "fetch_xor",
        "ldset" => "fetch_or",
        _ => return None,
    };
    let count = if op == "compare_exchange" { 3 } else { 2 };
    if args.len() < count {
        return None;
    }
    args.truncate(count);
    // the address comes last
    args.rotate_right(1);
    if n.contains("ldclr") {
        let v = std::mem::replace(&mut args[1], Expr::Undef);
        args[1] = Expr::Un(UnOp::Not, Box::new(v));
    }
    Some(format!("atomic_{op}_i{bits}"))
}

fn intrinsic(n: &str, args: &mut Vec<Expr>) -> String {
    let rest = &n["llvm.".len()..];
    let (base, width) = rest
        .rsplit_once(".i")
        .or_else(|| rest.rsplit_once(".f"))
        .map_or((rest, ""), |(b, w)| (b, w));
    // the C functions of `long double` (x87) end in `l`: the `double` ones would round it
    let l = if rest.ends_with(".f80") { "l" } else { "" };
    match base {
        "va_start" | "va_copy" => {
            for a in args {
                if let Expr::AddrOf(list) = a {
                    *a = std::mem::replace(&mut **list, Expr::Undef);
                }
            }
            base.to_string()
        }
        "bswap" => format!("__builtin_bswap{width}"),
        // the second argument only says what the optimizer may assume of zero or the minimum
        // `ctpop_i64`: `__builtin_popcount` would count only the low 32 bits
        "ctpop" => rest.replace('.', "_"),
        "abs" | "ctlz" | "cttz" => {
            args.truncate(1);
            rest.replace('.', "_")
        }
        "fma" | "fmuladd" if rest.ends_with(".f32") => "fmaf".into(),
        "fma" | "fmuladd" => format!("fma{l}"),
        "fabs" => format!("fabs{l}"),
        "sqrt" => format!("sqrt{l}"),
        "rint" => format!("rint{l}"),
        "floor" => format!("floor{l}"),
        "ceil" => format!("ceil{l}"),
        "trunc" => format!("trunc{l}"),
        "round" => format!("round{l}"),
        "minnum" | "minimum" => format!("fmin{l}"),
        "maxnum" | "maximum" => format!("fmax{l}"),
        "copysign" => format!("copysign{l}"),
        "sin" | "cos" | "log2" | "exp2" | "roundeven" => format!("{base}{l}"),
        "bitreverse" => format!("bitreverse_i{width}"),
        "fshl" | "fshr" if args.len() == 3 && args[0] == args[1] && width != "128" => {
            args.remove(1);
            format!(
                "__builtin_rotate{}{width}",
                if base == "fshl" { "left" } else { "right" }
            )
        }
        _ => rest.replace('.', "_"),
    }
}

impl<'a> S<'a> {
    fn idx(&self, l: &str) -> usize {
        self.index.get(l).copied().unwrap_or(0)
    }

    fn label(&self, b: usize) -> String {
        self.f.blocks[b].label.clone()
    }

    fn var(&mut self, n: &str) -> String {
        if let Some(v) = self.params.get(n).or_else(|| self.vars.get(n)) {
            return v.clone();
        }
        // a value that shares the variable of another
        if let Some(first) = self.coalesced.get(n).filter(|f| *f != n).cloned() {
            let v = self.var(&first);
            self.vars.insert(n.to_string(), v.clone());
            return v;
        }
        // not the name of a parameter (`v1` is a register of AArch64)
        let v = loop {
            self.next_var += 1;
            let v = format!("v{}", self.next_var);
            if !self.params.values().any(|p| *p == v) {
                break v;
            }
        };
        self.vars.insert(n.to_string(), v.clone());
        let ty = self
            .hints
            .get(n)
            .or_else(|| self.local_ty.get(n))
            .cloned()
            .unwrap_or(Ty::Int(64));
        self.var_ty.push((v.clone(), ty));
        if let Some(k) = self.slot_of.get(n) {
            self.slots.push((v.clone(), k.clone()));
        }
        v
    }

    fn tmp(&mut self, like: &str) -> String {
        self.next_tmp += 1;
        let v = format!("tmp{}", self.next_tmp);
        let ty = self
            .var_ty
            .iter()
            .find(|(n, _)| n == like)
            .map_or(Ty::Int(64), |x| x.1.clone());
        self.var_ty.push((v.clone(), ty));
        v
    }

    fn val(&mut self, v: &Value) -> Expr {
        match v {
            // its address, and an array on x86-64 stands for its address
            Value::Local(n) if let Some(l) = self.lists.get(n).copied() => {
                let list = Expr::Var(self.var(n));
                match l {
                    Layout::X86_64 => list,
                    _ => Expr::AddrOf(Box::new(list)),
                }
            }
            Value::Local(n) => {
                if let Some(e) = self.deferred.remove(n) {
                    self.pending.retain(|p| p != n);
                    if let Some(l) = self.dloc.remove(n) {
                        self.min_loc = Some(self.min_loc.map_or(l, |m| m.min(l)));
                    }
                    return e;
                }
                Expr::Var(self.var(n))
            }
            Value::Int(i) => u64::try_from(*i)
                .ok()
                .and_then(|a| self.o.string_addrs.get(&a))
                .map_or(Expr::Int(*i), |t| Expr::Str(t.clone())),
            Value::Float(s) => {
                if let Some(pos) = s.strip_prefix('-') {
                    Expr::Un(UnOp::Neg, Box::new(Expr::Name(pos.to_string())))
                } else {
                    Expr::Name(s.clone())
                }
            }
            Value::Bool(b) => Expr::Bool(*b),
            Value::Global(g) => self
                .o
                .strings
                .get(g)
                .map_or_else(|| Expr::Global(g.clone()), |s| Expr::Str(s.clone())),
            Value::GlobalOff(g, o) => Expr::PtrAdd(
                Box::new(Expr::Global(g.clone())),
                Box::new(Expr::Int(*o as i128)),
            ),
            Value::Undef => Expr::Undef,
            Value::Null => Expr::Int(0),
            Value::Raw(s) => match ir::const_add_sub(s) {
                // an address minus an address (a table of offsets from its base)
                Some((add, x, y)) => {
                    let side = |me: &mut Self, v: &Value| {
                        let e = me.val(v);
                        if matches!(v, Value::Global(_) | Value::GlobalOff(..)) {
                            Expr::Cast {
                                ty: Ty::Int(64),
                                signed: false,
                                e: Box::new(e),
                            }
                        } else {
                            e
                        }
                    };
                    let (x, y) = (side(self, &x), side(self, &y));
                    Expr::bin(if add { BinOp::Add } else { BinOp::Sub }, x, y)
                }
                None => Expr::Raw(s.clone()),
            },
        }
    }

    /// Drop the trailing arguments that are no arguments: registers nobody set, and (for ABIs
    /// with many argument registers) parameters passed straight on.
    fn trim_args(&self, a: &mut Vec<Expr>) {
        while match a.last() {
            Some(e) => self.no_argument(e),
            None => false,
        } {
            a.pop();
        }
    }

    /// A call through a pointer. Where numbers with a fraction are passed or come back, the
    /// pointer has a type that says so.
    fn pointer_call(&self, callee: Expr, a: Vec<Expr>, args: &[Value], result: &Ty) -> Expr {
        let float = |v: &Value| self.is_float(v) && !self.is_long_double(v);
        // the floating-point arguments come after those in the integer registers, which are trimmed
        let (floats, mut ints): (Vec<_>, Vec<_>) =
            (a.into_iter().zip(args)).partition(|(_, v)| float(v) && !self.o.positional_floats);
        while ints.last().is_some_and(|(e, _)| self.no_argument(e)) {
            ints.pop();
        }
        let all: Vec<(Expr, &Value)> = ints.into_iter().chain(floats).collect();
        let single = |t: Option<&Ty>| matches!(t, Some(Ty::Other(t)) if t == "float");
        // without a list of them, C passes a `float` as a `double`
        let list = if all.iter().any(|(_, v)| single(self.type_of(v))) {
            let types = all.iter().map(|(_, v)| match self.type_of(v) {
                t if single(t) => "float",
                _ if float(v) => "double",
                _ => "i64",
            });
            types.collect::<Vec<_>>().join(", ")
        } else {
            String::new()
        };
        let returns = is_float(result) && !is_long(result);
        let callee = if returns || !list.is_empty() {
            let result = if returns {
                result.c(true)
            } else {
                "i64".into()
            };
            Expr::Cast {
                ty: Ty::Other(format!("{result} (*)({list})")),
                signed: true,
                e: Box::new(callee),
            }
        } else {
            callee
        };
        Expr::Call {
            callee: Box::new(callee),
            args: all.into_iter().map(|(e, _)| e).collect(),
        }
    }

    fn call(&mut self, callee: &Value, args: &[Value], result: &Ty) -> Expr {
        let mut a: Vec<Expr> = args.iter().map(|v| self.val(v)).collect();
        let Value::Global(name) = callee else {
            let c = self.val(callee);
            return self.pointer_call(c, a, args, result);
        };
        self.texts(name, args, &mut a);
        let mut name = name.clone();
        if let Some(n) = name.strip_prefix("__bunkai_ret") {
            // another result register of a call (see `Abi::results`)
            name = format!("__ret{n}");
        } else if let Some(r) = name.strip_prefix("__bunkai_reg_") {
            // non-argument live-in register of an ABI (see `Abi::live_in`)
            name = format!("__{r}");
        } else if name.starts_with("llvm.") {
            name = intrinsic(&name, &mut a);
        } else if name == "__bunkai_syscall" {
            name = "raw_syscall".into();
            self.syscall_args(&mut a);
        } else if name == "__bunkai_syscall_second" {
            // the second result register of the system call that returned the argument
            name = "raw_syscall_second".into();
        } else if let Some(plain) = outline_atomic(&name, &mut a) {
            name = plain;
        } else {
            // the floating-point arguments come last, as many as the callee takes (or stand at
            // their positions)
            let positional = self.o.positional_floats;
            let mut floats: Vec<FloatArg> = vec![];
            if !positional {
                let n = args.iter().rev().take_while(|v| self.is_float(v)).count();
                let named = proto::lookup(&name, &self.model).is_some()
                    || PRINTF.iter().any(|p| p.0 == name);
                // where the types of the parameters are known, those between the others too
                let from = a.len() - n;
                let mut k = 0;
                let (own, rest) = std::mem::take(&mut a).into_iter().partition(|_| {
                    k += 1;
                    k > from || named && self.is_float(&args[k - 1])
                });
                a = rest;
                let own: Vec<Expr> = own;
                let types = (0..args.len())
                    .filter(|&k| k >= from || named && self.is_float(&args[k]))
                    .map(|k| self.is_long_double(&args[k]));
                floats = own
                    .into_iter()
                    .zip(types)
                    .map(|(e, long)| FloatArg { e, long })
                    .collect();
            }
            if let Some(&(_, fmt, drop, plain)) = PRINTF.iter().find(|p| p.0 == name) {
                self.formatted(fmt, true, &mut a, floats);
                for &d in drop.iter().rev() {
                    if d < a.len() {
                        a.remove(d);
                    }
                }
                name = plain.to_string();
            } else if let Some(v) = self.o.variadics.get(&name) {
                self.formatted(v.named - 1, v.format, &mut a, floats);
            } else if positional {
                self.trim_positional(&name, &mut a, args);
            } else {
                self.trim_call(&name, &mut a, args, floats);
            }
        }
        Expr::Call {
            callee: Box::new(Expr::Global(ast_name(&name))),
            args: a,
        }
    }

    /// Is the argument `e` at position `k` what the register held on entry?
    fn left_over(&self, e: &Expr, k: usize) -> bool {
        let own = self.f.params.get(k).and_then(|(n, _)| self.params.get(n));
        matches!(e, Expr::Var(v) if own == Some(v))
    }

    /// The arguments of a function that takes any number of them after the one at `fmt`: what the
    /// conversions of the format there take, or else as many as were set. `known`: it is a format,
    /// even when nothing in it takes an argument.
    fn formatted(&mut self, fmt: usize, known: bool, a: &mut Vec<Expr>, mut floats: Vec<FloatArg>) {
        if let Some(Expr::Str(s)) = a.get(fmt)
            && let kinds = conversions(s)
            && (known || !kinds.is_empty())
        {
            // each conversion takes the next argument of its class
            let mut ints = a.split_off(fmt + 1).into_iter();
            for kind in kinds {
                let next = if !kind.float {
                    ints.next()
                } else if kind.long {
                    next_float(&mut floats, true)
                } else if self.o.float_varargs_in_ints {
                    ints.next().map(double_from_bits)
                } else {
                    next_float(&mut floats, false)
                };
                a.push(next.unwrap_or(Expr::Undef));
            }
        } else {
            // up to the first register nothing was put in
            if let Some(k) = a.iter().skip(fmt + 1).position(|e| *e == Expr::Undef) {
                a.truncate(fmt + 1 + k);
            }
            while a.len() > fmt + 1
                && a.last()
                    .is_some_and(|e| !known && self.left_over(e, a.len() - 1))
            {
                a.pop();
            }
            a.extend(floats.into_iter().map(|f| f.e));
        }
    }

    /// The short strings among the arguments `a` (`args` in the IR) of the library function `name`.
    fn texts(&self, name: &str, args: &[Value], a: &mut [Expr]) {
        if self.o.texts.is_empty() {
            return;
        }
        let text = |v: &Value| self.o.texts.get(&address(v)?);
        let known = PRINTF.iter().find(|p| p.0 == name).map(|p| p.1);
        let own = self.o.variadics.get(name).filter(|v| v.format);
        let format = known.or(own.map(|v| v.named - 1));
        let types = proto::lookup(name, &self.model).map_or(vec![], |p| p.params);
        for (k, (v, e)) in args.iter().zip(a).enumerate() {
            if (format == Some(k)
                || matches!(types.get(k), Some(Ty::Other(t)) if t == "const char *"))
                && !matches!(e, Expr::Str(_))
                && let Some(s) = text(v)
            {
                *e = Expr::Str(s.clone());
            }
        }
    }

    /// The number of a system call by its name (`SYS_write`), and as many arguments as the library
    /// function of the same name takes (`write`: three), or else as many as were set.
    fn syscall_args(&self, a: &mut Vec<Expr>) {
        let called = match (self.o.syscalls, a.first()) {
            (Some(t), Some(Expr::Int(n))) => crate::syscall::name(t, *n),
            _ => None,
        };
        let Some(called) = called else {
            self.trim_args(a);
            return;
        };
        a[0] = Expr::Name(format!("SYS_{called}"));
        match proto::lookup(called, &self.model) {
            Some(p) if !p.variadic => a.truncate(1 + p.params.len()),
            _ => self.trim_args(a),
        }
    }

    fn is_float(&self, v: &Value) -> bool {
        matches!(v, Value::Float(_)) || self.type_of(v).is_some_and(is_float)
    }

    fn is_long_double(&self, v: &Value) -> bool {
        match v {
            Value::Float(s) => s.ends_with('L') || s.starts_with("0xK"),
            v => self.type_of(v).is_some_and(is_long),
        }
    }

    fn type_of(&self, v: &Value) -> Option<&Ty> {
        let Value::Local(n) = v else { return None };
        let param = || self.f.params.iter().find(|p| p.0 == *n).map(|p| &p.1);
        self.local_ty.get(n).or_else(param)
    }

    /// [`Self::trim_call`] where each argument has a position (Microsoft x64): the arguments are in
    /// the order of the prototype already, and the floating-point ones stay where they are.
    fn trim_positional(&self, name: &str, a: &mut Vec<Expr>, args: &[Value]) {
        let float_at: Vec<bool> = args.iter().map(|v| self.is_float(v)).collect();
        let keep = |a: &mut Vec<Expr>, n: usize| {
            let mut k = 0;
            a.retain(|_| {
                let keep = k < n || float_at.get(k) == Some(&true);
                k += 1;
                keep
            });
        };
        if name == self.f.name {
            keep(a, self.self_arity);
        } else if let Some(p) = proto::lookup(name, &self.model) {
            let fixed = p.params.len();
            let rest = a.split_off(fixed.min(a.len()));
            a.resize(fixed, Expr::Undef);
            if p.variadic {
                a.extend(rest);
                while a.len() > fixed && a.last().is_some_and(|e| self.no_argument(e)) {
                    a.pop();
                }
            }
        } else if let Some(n) = known_arity(name).or_else(|| self.o.arity.get(name).copied()) {
            keep(a, n);
        } else {
            while a
                .len()
                .checked_sub(1)
                .is_some_and(|k| float_at.get(k) != Some(&true) && self.no_argument(&a[k]))
            {
                a.pop();
            }
        }
    }

    /// What a register holds that is no argument: nothing set it, or (for ABIs with many argument
    /// registers) it is a parameter passed straight on.
    fn no_argument(&self, e: &Expr) -> bool {
        match e {
            Expr::Undef => true,
            Expr::Var(v) => self.o.passed_along.is_some_and(|from| {
                let mut params = self.f.params.iter();
                params
                    .position(|(n, _)| self.params.get(n) == Some(v))
                    .is_some_and(|k| k >= from)
            }),
            _ => false,
        }
    }

    /// Drop the integer arguments the callee `name` does not take, and add the floating-point
    /// ones (`floats`): where its prototype puts them (`ldexp(x, n)`), or else last.
    fn trim_call(&self, name: &str, a: &mut Vec<Expr>, args: &[Value], mut floats: Vec<FloatArg>) {
        if name == self.f.name {
            a.truncate(self.self_arity);
        } else if let Some(p) = proto::lookup(name, &self.model) {
            let fixed = p.params.len();
            let mut ints = std::mem::take(a).into_iter();
            for t in &p.params {
                let next = if is_float(t) {
                    next_float(&mut floats, is_long(t))
                } else {
                    ints.next()
                };
                a.push(next.unwrap_or(Expr::Undef));
            }
            if p.variadic {
                a.extend(ints);
                // what the register held on entry beyond the fixed arguments is no argument
                while a.len() > fixed
                    && a.last()
                        .is_some_and(|e| *e == Expr::Undef || self.left_over(e, a.len() - 1))
                {
                    a.pop();
                }
                a.extend(floats.into_iter().map(|f| f.e));
            }
            return;
        } else if let Some(n) = known_arity(name).or_else(|| self.o.arity.get(name).copied()) {
            let mut k = 0;
            a.retain(|_| {
                k += 1;
                k <= n || self.is_long_double(&args[k - 1])
            });
        } else {
            self.trim_args(a);
        }
        a.extend(floats.into_iter().map(|f| f.e));
    }

    fn build(&mut self, i: &Inst) -> Expr {
        match &i.op {
            Op::Bin { op, a, b } => {
                let (a, b) = (self.val(a), self.val(b));
                bin(op, &i.ty, a, b)
            }
            Op::Icmp { pred, a, b } => {
                let (a, b) = (self.val(a), self.val(b));
                icmp(pred, &i.opty, a, b)
            }
            Op::Fcmp { pred, a, b } => {
                let (a, b) = (self.val(a), self.val(b));
                fcmp(pred, a, b)
            }
            Op::Cast { op, v } => {
                let e = self.val(v);
                cast(op, &i.opty, &i.ty, e)
            }
            Op::Select { c, a, b } => {
                let (c, a, b) = (self.val(c), self.val(a), self.val(b));
                logical(c, a, b)
            }
            Op::Load { ptr } => Expr::Deref {
                ty: i.ty.clone(),
                signed: i
                    .dest
                    .as_ref()
                    .and_then(|d| self.load_signs.get(d).copied())
                    .unwrap_or(i.ty.bits() > 8),
                ptr: Box::new(self.val(ptr)),
            },
            Op::Gep {
                ptr: Value::Local(n),
                idx,
            } if let Some(&l) = self.lists.get(n)
                && let [Value::Int(k)] = idx[..]
                && let Some((_, field)) = varargs::field(l, k as i64) =>
            {
                let list = Expr::Var(self.var(n));
                let list = match l {
                    Layout::X86_64 => Expr::Index(Box::new(list), Box::new(Expr::Int(0))),
                    _ => list,
                };
                Expr::AddrOf(Box::new(Expr::Member(Box::new(list), field.into())))
            }
            Op::Gep { ptr, idx } => {
                let p = self.val(ptr);
                let size = (i.opty.bits() / 8).max(1) as i128;
                idx.iter().fold(p, |p, ix| {
                    let o = self.val(ix);
                    let o = if size == 1 {
                        o
                    } else {
                        Expr::bin(BinOp::Mul, o, Expr::Int(size))
                    };
                    Expr::PtrAdd(Box::new(p), Box::new(o))
                })
            }
            Op::Call { callee, args } => self.call(callee, args, &i.ty),
            Op::Copy(v) => self.val(v),
            Op::Phi { .. } | Op::Dbg { .. } | Op::Store { .. } | Op::Other(_) => {
                Expr::Raw("?".into())
            }
        }
    }

    /// Materialise every pending (memory-reading) value, in order.
    fn flush(&mut self, out: &mut Vec<Stmt>) {
        for n in std::mem::take(&mut self.pending) {
            if let Some(e) = self.deferred.remove(&n) {
                let v = self.var(&n);
                if let Some(l) = self.dloc.remove(&n) {
                    out.push(Stmt::Loc(l));
                }
                out.push(Stmt::Assign(v, e));
            }
        }
    }

    /// Is the oldest pending value one that calls something? Only that one can be: whatever is
    /// pending is written before the next call, and a value made from it takes its place.
    fn call_waits(&self) -> bool {
        self.pending
            .first()
            .and_then(|n| self.deferred.get(n))
            .is_some_and(calls)
    }

    /// Write the pending call, before whatever may read what it has written.
    fn emit_call(&mut self, out: &mut Vec<Stmt>) {
        if self.call_waits() {
            let later = self.pending.split_off(1);
            self.flush(out);
            self.pending = later;
        }
    }

    /// C leaves the order open in which the operands of `i` are evaluated, and what is pending
    /// but no operand is written before a store and a call: a call that waits goes first.
    fn order_operands(&mut self, i: &Inst, out: &mut Vec<Stmt>) {
        if self.pending.len() < 2 || !self.call_waits() {
            return;
        }
        let one = |v: &&Value| matches!(v, Value::Local(n) if self.pending.contains(n));
        if matches!(i.op, Op::Store { .. } | Op::Call { .. })
            || i.op.values().iter().filter(|v| one(v)).count() >= 2
        {
            self.emit_call(out);
        }
    }

    /// The same at the end of block `b`: its condition may use the call, but what goes to the
    /// next blocks is evaluated after the condition, and maybe on one of the ways only.
    fn order_exit(&mut self, b: usize, out: &mut Vec<Stmt>) {
        let used = match &self.f.blocks[b].term {
            Term::CondBr(Value::Local(n), ..)
            | Term::Ret(Some(Value::Local(n)))
            | Term::Switch {
                v: Value::Local(n), ..
            } => self.pending.first() == Some(n),
            Term::Br(_) => self.pending.len() == 1,
            _ => false,
        };
        if !used {
            self.emit_call(out);
        }
    }

    fn emit_block(&mut self, b: usize) -> Vec<Stmt> {
        let f = self.f;
        let mut out = vec![];
        self.flush(&mut out);
        for inst in &f.blocks[b].insts {
            self.min_loc = inst.loc;
            match &inst.op {
                Op::Phi { .. } | Op::Dbg { .. } => {}
                _ if inst.dest.as_ref().is_some_and(|d| self.folded.contains(d)) => {}
                Op::Other(t)
                    if let Some(ty) = local_type(t)
                        && inst.dest.is_some() =>
                {
                    // the stack frame, or a piece of it LLVM split off: a local byte array
                    let d = inst.dest.clone().unwrap();
                    let mut name = ast_name(&d);
                    while self.var_ty.iter().any(|v| v.0 == name)
                        || self.params.values().any(|p| *p == name)
                    {
                        name.push('_');
                    }
                    self.vars.insert(d, name.clone());
                    self.var_ty.push((name, Ty::Other(ty)));
                }
                Op::Other(t) => out.push(Stmt::Comment(t.clone())),
                Op::Store { val, ptr } => {
                    self.order_operands(inst, &mut out);
                    let v = self.val(val);
                    let p = self.val(ptr);
                    self.flush(&mut out);
                    self.mark(&mut out);
                    out.push(Stmt::Store {
                        ty: inst.opty.clone(),
                        ptr: p,
                        val: v,
                    });
                }
                op => {
                    self.order_operands(inst, &mut out);
                    let e = self.build(inst);
                    let is_call = matches!(op, Op::Call { .. });
                    if is_call {
                        self.flush(&mut out); // earlier loads / calls happen before this call
                    }
                    let Some(d) = &inst.dest else {
                        self.mark(&mut out);
                        out.push(Stmt::Expr(e));
                        continue;
                    };
                    let users = self.uses.get(d).cloned().unwrap_or_default();
                    if let Some(st) = self.results_of(d, !users.is_empty(), &e) {
                        self.mark(&mut out);
                        out.push(st);
                        continue;
                    }
                    match users.len() {
                        0 => {
                            if is_call {
                                self.mark(&mut out);
                                out.push(Stmt::Expr(e));
                            }
                        }
                        1 if !e.has_effect() => {
                            self.defer_loc(d);
                            self.deferred.insert(d.clone(), e);
                        }
                        1 if users[0] == b => {
                            // it is as old as the call in it
                            let at = if calls(&e) { 0 } else { self.pending.len() };
                            self.pending.insert(at, d.clone());
                            self.defer_loc(d);
                            self.deferred.insert(d.clone(), e);
                        }
                        _ => {
                            if e.has_effect() && !calls(&e) {
                                self.emit_call(&mut out);
                            }
                            let v = self.var(d);
                            self.mark(&mut out);
                            out.push(Stmt::Assign(v, e));
                        }
                    }
                }
            }
        }
        self.order_exit(b, &mut out);
        out
    }

    /// The statement for a call whose further result registers are read: `a, b := f()`.
    fn results_of(&mut self, d: &str, first: bool, call: &Expr) -> Option<Stmt> {
        let reads = self.results.get(d)?.clone();
        let used: Vec<(usize, String)> = reads
            .into_iter()
            .filter(|(_, v)| self.uses.contains_key(v))
            .collect();
        let last = used.iter().map(|r| r.0).max()?;
        let mut names = vec!["_".to_string(); last + 1];
        if first {
            names[0] = self.var(d);
        }
        for (n, v) in used {
            // Block splitting can copy a read of the same result register: all copies share
            // the one variable the call statement assigns.
            if names[n] == "_" {
                names[n] = self.var(&v);
            } else {
                self.vars.insert(v, names[n].clone());
            }
        }
        Some(Stmt::Results(names, call.clone()))
    }

    /// Marker for the statement about to be pushed.
    fn mark(&self, out: &mut Vec<Stmt>) {
        if let Some(l) = self.min_loc {
            out.push(Stmt::Loc(l));
        }
    }

    fn defer_loc(&mut self, d: &str) {
        if let Some(l) = self.min_loc {
            self.dloc.insert(d.to_string(), l);
        }
    }

    /// Phi assignments for the edge `from -> to`, as a sequence that keeps parallel-copy meaning.
    fn edge(&mut self, from: usize, to: usize) -> Vec<Stmt> {
        let mut copies = vec![];
        let edge_loc = self.f.blocks[from].term_loc;
        let saved_loc = self.min_loc.take();
        let n = self.phis[to].len();
        for k in 0..n {
            let (dest, inc, phi_loc) = {
                let p = &self.phis[to][k];
                (
                    p.dest.clone(),
                    p.inc
                        .iter()
                        .find(|(_, pred)| *pred == from)
                        .map(|x| x.0.clone()),
                    p.loc,
                )
            };
            let Some(v) = inc else { continue };
            if v == Value::Undef {
                continue;
            }
            let e = self.val(&v);
            // An inlined RHS still represents its original instruction. A plain
            // copy belongs to the edge, with the phi location as a fallback.
            let loc = self.min_loc.take().or(edge_loc).or(phi_loc);
            let d = self.var(&dest);
            if e != Expr::Var(d.clone()) {
                copies.push((d, e, loc));
            }
        }
        self.min_loc = saved_loc;
        let mut out = vec![];
        while !copies.is_empty() {
            let ready = (0..copies.len()).find(|&i| {
                !copies
                    .iter()
                    .enumerate()
                    .any(|(j, (_, e, _))| j != i && e.reads(&copies[i].0))
            });
            match ready {
                Some(i) => {
                    let (d, e, loc) = copies.remove(i);
                    out.extend(loc.map(Stmt::Loc));
                    out.push(Stmt::Assign(d, e));
                }
                None => {
                    // a cycle (swap): save one destination first
                    let d = copies[0].0.clone();
                    let t = self.tmp(&d);
                    out.extend(edge_loc.or(copies[0].2).map(Stmt::Loc));
                    out.push(Stmt::Assign(t.clone(), Expr::Var(d.clone())));
                    for (_, e, _) in &mut copies {
                        e.walk_mut(&mut |x| {
                            if matches!(x, Expr::Var(v) if *v == d) {
                                *x = Expr::Var(t.clone());
                            }
                        });
                    }
                }
            }
        }
        out
    }
}

impl Source for S<'_> {
    fn label(&self, b: usize) -> String {
        S::label(self, b)
    }

    fn block(&mut self, b: usize) -> Vec<Stmt> {
        self.emit_block(b)
    }

    fn edge(&mut self, from: usize, to: usize) -> Vec<Stmt> {
        S::edge(self, from, to)
    }

    fn exit(&mut self, b: usize) -> (Option<u32>, Exit) {
        let f = self.f;
        self.min_loc = f.blocks[b].term_loc;
        match &f.blocks[b].term {
            Term::Ret(v) => {
                let e = v.as_ref().map(|v| self.val(v));
                let e = if self.void_ret { None } else { e };
                (self.min_loc, Exit::End(Stmt::Return(e)))
            }
            Term::Unreachable => (None, Exit::End(Stmt::Unreachable)),
            Term::Br(t) => (self.min_loc, Exit::Jump(self.idx(t))),
            Term::CondBr(c, t, e) => {
                let cond = self.val(c);
                let (then, els) = (self.idx(t), self.idx(e));
                (self.min_loc, Exit::Branch { cond, then, els })
            }
            Term::Switch { v, default, cases } => {
                let value = self.val(v);
                let mut groups: Vec<(usize, Vec<i128>, bool)> = vec![];
                for (n, l) in cases {
                    let t = self.idx(l);
                    match groups.iter_mut().find(|g| g.0 == t) {
                        Some(g) => g.1.push(*n),
                        None => groups.push((t, vec![*n], false)),
                    }
                }
                let d = self.idx(default);
                match groups.iter_mut().find(|g| g.0 == d) {
                    Some(g) => g.2 = true,
                    None => groups.push((d, vec![], true)),
                }
                (self.min_loc, Exit::Switch { value, groups })
            }
        }
    }

    /// A block that only returns (after its phis): repeating it beats a goto.
    fn tiny_exit(&mut self, b: usize) -> Option<Stmt> {
        let blk = &self.f.blocks[b];
        if blk.insts.iter().any(|i| !matches!(i.op, Op::Phi { .. })) {
            return None;
        }
        match &blk.term {
            Term::Unreachable => Some(Stmt::Unreachable),
            Term::Ret(None) => Some(Stmt::Return(None)),
            Term::Ret(Some(v)) => {
                let own = matches!(v, Value::Local(n) if blk.insts.iter().any(|i| i.dest.as_deref() == Some(n)));
                if !(own || !matches!(v, Value::Local(_))) {
                    return None;
                }
                let e = if self.void_ret {
                    None
                } else {
                    Some(self.val(v))
                };
                Some(Stmt::Return(e))
            }
            _ => None,
        }
    }
}

/// With C types known: `*(long *)(argv + i * 8)` becomes `argv[i]`, and a cast to the type a
/// variable already has disappears.
fn retype(f: &mut Function, model: &DataModel) {
    let types: HashMap<String, Ty> = f.params.iter().chain(&f.locals).cloned().collect();
    let ty_of = |e: &Expr| match e {
        Expr::Var(v) => types.get(v).cloned(),
        _ => None,
    };
    // a widening cast of an index (`(long)i`) is not worth showing
    let plain = |e: &Expr| match e {
        Expr::Cast {
            ty: Ty::Int(64), e, ..
        } if matches!(**e, Expr::Var(_)) => (**e).clone(),
        e => e.clone(),
    };
    let rewrite = |e: &Expr| -> Option<Expr> {
        if let Expr::Cast {
            ty,
            signed,
            e: inner,
        } = e
            && ty_of(inner).is_some_and(|t| match (&t, ty) {
                (Ty::Int(a), Ty::Int(b)) => a == b && *signed,
                (Ty::UInt(a), Ty::Int(b)) => a == b && !*signed,
                (t, ty) => t == ty,
            })
        {
            return Some((**inner).clone());
        }
        let Expr::Deref { ty, ptr, .. } = e else {
            return None;
        };
        let Expr::Bin(BinOp::Add, a, b) = &**ptr else {
            return None;
        };
        let width = ty.bits() as u64 / 8;
        if width == 0 {
            return None;
        }
        for (p, o) in [(a, b), (b, a)] {
            let Some(t) = ty_of(p) else { continue };
            if proto::pointee_size(&t, model) != Some(width) {
                continue;
            }
            let idx = match &**o {
                Expr::Int(k) if *k % width as i128 == 0 => Expr::Int(*k / width as i128),
                Expr::Bin(BinOp::Shl, x, s) if matches!(**s, Expr::Int(k) if k < 64 && 1u64 << k == width) => {
                    plain(x)
                }
                Expr::Bin(BinOp::Mul, x, m) if matches!(**m, Expr::Int(k) if k as u64 == width) => {
                    plain(x)
                }
                o if width == 1 => plain(o),
                _ => continue,
            };
            return Some(Expr::Index(p.clone(), Box::new(idx)));
        }
        None
    };
    // casts first, so that the indices the second pass sees are already plain
    for casts in [true, false] {
        let mut fix = |e: &mut Expr| {
            if matches!(e, Expr::Cast { .. }) == casts
                && let Some(n) = rewrite(e)
            {
                *e = n;
            }
        };
        for st in &mut f.body {
            st.each_expr_mut(&mut |e| e.walk_mut(&mut fix));
        }
    }
    // what is left adds bytes to a pointer: say so in elements, as C reads `p + 1`
    let wide = |e: &Expr| {
        let t = ty_of(e)?;
        proto::pointee_size(&t, model)
            .filter(|n| *n > 1)
            .map(i128::from)
    };
    let bytes = |e: &mut Box<Expr>| {
        **e = Expr::Cast {
            ty: Ty::Other("char *".into()),
            signed: true,
            e: e.clone(),
        }
    };
    let mut scale = |e: &mut Expr| {
        let Expr::Bin(BinOp::Add | BinOp::Sub, a, b) = e else {
            return;
        };
        match (wide(a), wide(b), &mut **b) {
            (Some(n), None, Expr::Int(k)) if *k % n == 0 => *k /= n,
            (Some(_), other, _) => {
                bytes(a);
                if other.is_some() {
                    bytes(b);
                }
            }
            (None, Some(_), _) => bytes(b),
            _ => {}
        }
    };
    for st in &mut f.body {
        st.each_expr_mut(&mut |e| e.walk_mut(&mut scale));
    }
}

/// A name that can be a C variable as it is.
fn is_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}
