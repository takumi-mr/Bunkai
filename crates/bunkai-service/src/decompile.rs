//! Decompilation of one function: lift → LLVM → structure (the glue shared by the CLI and the UI).

use crate::profile::{self, Stage};
use bunkai_core::strings::StringEntry;
use bunkai_core::{Arch, Format, Function, Program};
use bunkai_decomp::{
    DataModel, Layouts, Options, TypeStyle, ast, extent, globals, implicit, ir, legalize, pointers,
    proto, sret, structs, structure, texts, unit,
};
use bunkai_lang::Lang;
use rayon::prelude::*;
use std::borrow::Borrow;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

mod route;

pub(crate) use route::{findings as recovered_findings, prepare_module};

pub(crate) type ParsedModule = Arc<[ir::Func]>;
/// String literals by global name and by address.
type Literals = (Arc<HashMap<String, String>>, Arc<HashMap<u64, String>>);
type ModuleSlot = Arc<Mutex<Option<ParsedModule>>>;

/// Per-language facts and lazily analyzed functions, owned by one Program.
struct Analysis {
    by_name: HashMap<String, u64>,
    caps: HashMap<u64, usize>,
    modules: Mutex<HashMap<u64, ModuleSlot>>,
    /// see [`Arities`]
    arities: Mutex<HashMap<(String, u32), Option<usize>>>,
    /// function -> the first argument that some call to it leaves unset, once all are known
    unset: OnceLock<HashMap<String, usize>>,
    /// the 32-bit parameters and results, known at the same time
    narrow: OnceLock<Arc<bunkai_decomp::narrow::Narrow>>,
    /// how far the work on [`Analysis::ready`] is
    whole: Mutex<Phase>,
    /// what all functions say together, once it is known
    ready: OnceLock<Arc<Whole>>,
    /// there are too many functions to look at them all on request
    large: OnceLock<bool>,
    /// the whole is made in the background: a request does not wait for it, and does
    /// without it until it is ready
    background: AtomicBool,
    /// see [`call_targets`]
    targets: OnceLock<HashMap<String, Option<u64>>>,
    /// see [`Analysis::global`]
    globals: OnceLock<HashMap<String, u32>>,
    /// see [`Analysis::extent`]
    places: OnceLock<HashMap<String, u64>>,
    /// string literals by global name and by address, see [`options`]
    strings: OnceLock<Literals>,
    /// see [`demangled`]
    names: OnceLock<Arc<HashMap<String, String>>>,
}

/// The pointer types of the result and of the parameters of a function.
type Pointers = (Option<ast::Ty>, Vec<Option<ast::Ty>>);

/// The result and the parameters of a function, and whether it takes more of them.
type Signature = (ast::Ty, Vec<(String, ast::Ty)>, bool);

/// What is learnt by decompiling every function of a program.
struct Whole {
    structs: Arc<structs::Table>,
    /// how far each function goes from the addresses it is given
    extents: HashMap<u64, extent::Ends>,
    /// result and parameters of each function, before structures
    signatures: HashMap<u64, Signature>,
    /// the pointers among them, see [`pointers::signature`]
    pointers: HashMap<u64, Pointers>,
    /// the types of the global variables
    globals: globals::Table,
    /// functions that look as if they returned nothing, but whose result is used
    valued: HashSet<u64>,
    /// each function as [`plain`] makes it, which is what the signatures were taken from
    plain: HashMap<u64, Vec<ast::Function>>,
}

fn analysis(p: &Program, lang: &dyn Lang) -> Arc<Analysis> {
    p.artifacts
        .get_or_init_shared(&format!("decompile.analysis.{}", lang.id()), || Analysis {
            by_name: p
                .functions
                .values()
                .filter(|g| g.thunk_of.is_none())
                .map(|g| (bunkai_llvm::ident(&g.name), g.addr))
                .collect(),
            caps: lang.max_params(p),
            modules: Mutex::default(),
            arities: Mutex::default(),
            unset: OnceLock::new(),
            narrow: OnceLock::new(),
            whole: Mutex::new(Phase::Idle),
            ready: OnceLock::new(),
            large: OnceLock::new(),
            background: AtomicBool::new(false),
            targets: OnceLock::new(),
            globals: OnceLock::new(),
            places: OnceLock::new(),
            strings: OnceLock::new(),
            names: OnceLock::new(),
        })
}

impl Analysis {
    /// See [`Options::passed_along`].
    fn passed_along(&self, name: &str, lang: &dyn Lang) -> Option<usize> {
        if lang.ignore_indirect_args() {
            return Some(0);
        }
        let unset = self.unset.get().and_then(|u| u.get(name).copied());
        if name == "main" && lang.id() == "c" {
            // `main(argc, argv, envp)`: the start code passes no more
            return Some(unset.map_or(3, |k| k.min(3)));
        }
        unset
    }

    /// The same module serves the structurer and arity inference. Keep locations
    /// so that a function first seen as a callee can still be displayed later.
    fn module(&self, p: &Program, f: &Function, lang: &dyn Lang) -> Result<ParsedModule, String> {
        self.module_with(p, f, lang, None)
    }

    fn module_with(
        &self,
        p: &Program,
        f: &Function,
        lang: &dyn Lang,
        raw: Option<&str>,
    ) -> Result<ParsedModule, String> {
        let parse = || {
            let text = match raw {
                Some(ir) => profile::time(Stage::Optimize, || bunkai_llvm::optimize(ir))?,
                None => optimized(p, f, true, lang)?,
            };
            let layout = va_list(p, lang);
            let (syscalls, model) = (syscall_table(p), model_for(p));
            profile::time(Stage::Parse, || {
                let module = ir::parse_module(&text)?;
                let module = module.into_iter().map(|mut f| {
                    name_threads(p, &mut f);
                    if let Some(t) = syscalls {
                        bunkai_decomp::syscall::trim(&mut f, t, &model);
                    }
                    match layout {
                        Some(l) => bunkai_decomp::varargs::recover(f, l),
                        None => f,
                    }
                });
                Ok(module.collect())
            })
        };
        if !p.functions.get(&f.addr).is_some_and(|g| std::ptr::eq(f, g)) {
            return parse();
        }
        let slot = Arc::clone(self.modules.lock().unwrap().entry(f.addr).or_default());
        // Hold only this function's lock during optimization. It is released
        // before looking at any callees, and failed optimizations can be retried.
        let mut cached = slot.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(module) = &*cached {
            return Ok(Arc::clone(module));
        }
        let module = parse()?;
        *cached = Some(Arc::clone(&module));
        Ok(module)
    }
}

/// Name the variables that each thread has its own of (see [`bunkai_decomp::thread`]).
fn name_threads(p: &Program, f: &mut ir::Func) {
    use bunkai_decomp::thread::{Asked, Threads, name};
    let data = &p.bin.thread_data;
    let place = |(name, by): (String, u64)| (bunkai_llvm::ident(&name), by as i64);
    let slot = |a: &u64| match p.labels.get(a) {
        Some(l) => bunkai_llvm::ident(l),
        None => format!("g_{a:x}"),
    };
    let named = name(
        f,
        &Threads {
            from_pointer: &|off| data.from_pointer(off).map(place),
            from_start: &|off| data.at(u64::try_from(off).ok()?).map(place),
            asked: &|name| {
                let (_, asked) = data.slots.iter().find(|(a, _)| slot(a) == name)?;
                Some(match asked {
                    Some(v) => Asked::Variable(bunkai_llvm::ident(v)),
                    None => Asked::Start,
                })
            },
        },
    );
    for v in named {
        if let Some(bits) = data.width(&v) {
            f.globals.insert(v, bits);
        }
    }
}

/// The table that names the numbers of the system calls of the binary's system.
fn syscall_table(p: &Program) -> Option<bunkai_decomp::syscall::Table> {
    use bunkai_decomp::syscall::Table;
    let arch = p.bin.info.arch;
    match p.bin.info.format {
        Format::Elf if p.bin.toolchain.is_linux_elf() => match arch {
            Arch::X86_64 => Some(Table::LinuxX86_64),
            Arch::Arm64 | Arch::RiscV64 => Some(Table::LinuxGeneric),
            Arch::RiscV32 => Some(Table::LinuxRiscV32),
            _ => None,
        },
        Format::Elf if p.bin.toolchain.os_abi == Some(9) => Some(Table::FreeBsd),
        Format::MachO => match arch {
            Arch::X86_64 => Some(Table::DarwinX86_64),
            Arch::Arm64 => Some(Table::Darwin),
            _ => None,
        },
        _ => None,
    }
}

/// How functions with a variable number of arguments find them, where the code is C.
fn va_list(p: &Program, lang: &dyn Lang) -> Option<bunkai_decomp::varargs::Layout> {
    use bunkai_decomp::varargs::Layout;
    if p.bin.info.format != Format::Elf || lang.abi(p).name != "sysv" {
        return None;
    }
    match p.bin.info.arch {
        Arch::X86_64 => Some(Layout::X86_64),
        Arch::Arm64 => Some(Layout::Arm64),
        Arch::RiscV64 => Some(Layout::RiscV64),
        _ => None,
    }
}

/// The string at `a`, when it is a constant: in memory nothing writes to, up to its NUL.
fn text(p: &Program, a: u64) -> Option<String> {
    const LONGEST: usize = 1 << 16;
    let s = p.bin.section_at(a)?;
    if s.write || s.exec {
        return None;
    }
    let bytes = p.bin.read(a, LONGEST)?;
    let end = bytes.iter().position(|&b| b == 0)?;
    String::from_utf8(bytes[..end].to_vec()).ok()
}

/// The string that the global variable `name` is, as something that is used as a `char *`: one
/// that is too short to be listed among the strings of the program.
fn short_text(p: &Program, name: &str) -> Option<String> {
    let a = u64::from_str_radix(name.strip_prefix("g_")?, 16).ok()?;
    let s = text(p, a)?;
    if !s.is_empty() {
        let shown = |c: char| !c.is_control() || matches!(c, '\n' | '\r' | '\t' | '\u{1b}');
        return s.chars().all(shown).then_some(s);
    }
    // a zero is an empty string where numbers are not, or where the linker took the end of
    // another string for it
    let before = p.bin.read(a.checked_sub(1)?, 1)?;
    (a % 4 != 0 || matches!(before[0], b' '..=b'~' | b'\n')).then_some(s)
}

/// The literal to show for `s`, unless it is no constant (a buffer with a first value) or no
/// string of C (it goes on with bytes that are no text).
fn literal(p: &Program, lang: &dyn Lang, s: &StringEntry) -> Option<String> {
    let whole = s.encoding != "ascii"
        // the strings of Rust have a length and no NUL
        || lang.id() == "rust"
        || p.bin.wasm.is_some()
        || p.bin.info.format == Format::Raw;
    if whole {
        Some(s.value.clone())
    } else {
        text(p, s.addr)
    }
}

/// See [`Options::float_varargs_in_ints`].
fn float_varargs_in_ints(p: &Program, lang: &dyn Lang) -> bool {
    // Microsoft x64 passes them in both
    lang.abi(p).positional()
        || matches!(
            (p.bin.info.arch, p.bin.info.format),
            (Arch::RiscV32 | Arch::RiscV64, _) | (Arch::Arm64, Format::Pe)
        )
}

/// Options for the structurer: string literals by global name, argument counts of callees.
pub fn options(p: &Program, module: &[ir::Func], lang: &dyn Lang) -> Options {
    let analysis = analysis(p, lang);
    let mut o = Options {
        model: Some(model_for(p)),
        ..Options::default()
    };
    let (strings, addrs) = analysis.literals(p, lang);
    o.strings = Arc::clone(strings);
    o.string_addrs = Arc::clone(addrs);
    if lang.c_strings() {
        let insts = module
            .iter()
            .flat_map(|f| f.blocks.iter().flat_map(|b| &b.insts));
        for i in insts {
            if let ir::Op::Call { args, .. } = &i.op {
                let known = args.iter().filter_map(structure::address);
                o.texts.extend(known.filter_map(|a| Some((a, text(p, a)?))));
            }
        }
    }
    o.passed_along = module
        .first()
        .and_then(|m| analysis.passed_along(&m.name, lang));
    o.narrow = analysis.narrow.get().cloned();
    o.untyped_globals = !lang.typed_globals();
    // Microsoft x64 passes them in both
    o.positional_floats = lang.abi(p).positional();
    o.float_varargs_in_ints = float_varargs_in_ints(p, lang);
    // the numbers of the system calls the lifter makes (see `bunkai_llvm`)
    o.syscalls = syscall_table(p);
    let ar = Arities {
        p,
        lang,
        analysis: &analysis,
        model: model_for(p),
    };
    if let [m] = module
        && let Some(addr) = analysis.by_name.get(&m.name)
    {
        o.max_params = analysis.caps.get(addr).copied();
        if !(lang.id() == "zig" && p.bin.debug.zig_signatures.contains_key(addr))
            && let Some(f) = p.bin.debug.functions.get(addr)
        {
            o.param_names = if lang.abi(p).name == "win64" {
                f.win64_integer_names()
            } else {
                f.integer_names()
            };
            // the address of the result takes the first register
            if lang.aggregate_result(p, *addr).is_some() {
                o.param_names.insert(0, "sret".into());
            }
        }
    }
    for callee in module.iter().flat_map(|m| m.callees()) {
        if let Some(n) = ar.of(&callee, ARITY_DEPTH) {
            o.arity.insert(callee.clone(), n);
        }
        if let Some(v) = ar.variadic(&callee, ARITY_DEPTH) {
            o.variadics.insert(callee, v);
        }
    }
    o
}

/// The function's IR after LLVM's simplification (`locs`: keep the machine addresses as debug locations).
pub fn optimized(p: &Program, f: &Function, locs: bool, lang: &dyn Lang) -> Result<String, String> {
    let l = profile::time(Stage::Lift, || {
        bunkai_llvm::lift_abi(p, f, locs, &lang.abi(p))
    })?;
    profile::time(Stage::Optimize, || bunkai_llvm::optimize(&l.ir))
}

/// Decompile the function into AST form (statements carry `Stmt::Loc` markers, see [`line_addrs`]).
pub fn decompile(p: &Program, f: &Function, lang: &dyn Lang) -> Result<Vec<ast::Function>, String> {
    Ok(with_structs(p, f, lang, &[])?.0)
}

/// [`decompile`] with the user's structure edits, and the structures it chose from.
fn with_structs(
    p: &Program,
    f: &Function,
    lang: &dyn Lang,
    edits: &[structs::Edit],
) -> Result<(Vec<ast::Function>, Arc<structs::Table>), String> {
    let a = route::ast(p, f, lang, edits)?;
    Ok(match Arc::try_unwrap(a) {
        Ok(a) => (a.functions, a.structs),
        Err(a) => (a.functions.clone(), Arc::clone(&a.structs)),
    })
}

/// The structured function from its optimized IR `module`, the structures it chose from,
/// and the types of its calls: the stage of the route that makes the AST.
fn structure(
    p: &Program,
    f: &Function,
    module: &ParsedModule,
    lang: &dyn Lang,
    edits: &[structs::Edit],
) -> Result<(Vec<ast::Function>, Arc<structs::Table>), String> {
    let whole = program(p, lang);
    let same = p.functions.get(&f.addr).is_some_and(|g| std::ptr::eq(f, g));
    let mut fs = match whole
        .as_ref()
        .filter(|_| same)
        .and_then(|w| w.plain.get(&f.addr))
    {
        Some(fs) => fs.clone(),
        None => {
            let o = profile::time(Stage::Options, || options(p, module, lang));
            decompile_module(p, lang, module, &o)
        }
    };
    let model = model_for(p);
    let analysis = analysis(p, lang);
    let targets = analysis.targets.get_or_init(|| call_targets(p, lang));
    let table = match &whole {
        Some(w) => Arc::clone(&w.structs),
        None => Arc::new(fs.first().map_or_else(structs::Table::default, |d| {
            structs::solve_one(
                f.addr,
                struct_facts(p, d, &model),
                &|name| targets.get(name).copied().flatten(),
                &model,
            )
        })),
    };
    for d in fs.iter_mut().take(1) {
        if whole.as_ref().is_some_and(|w| w.valued.contains(&f.addr)) {
            d.ret = ast::Ty::Int(64);
        }
        restore_results(p, f.addr, lang, d);
        let extents = |name: &str| {
            let own = own_target(targets, name)?;
            let ends = whole.as_ref().and_then(|w| w.extents.get(&own));
            Some(ends.cloned().unwrap_or_default())
        };
        d.reaches = extent::of_calls(d, &extents, &exported_names(p), &model);
        let resolve = |name: &str| targets.get(name).copied().flatten();
        table.apply(d, f.addr, &resolve, edits, &model);
    }
    // the output of the other profiles is only like their language, not C
    if lang.id() == "c" {
        // the same names are asked for with every type that is tried for a variable
        let of_call = remembered(|name| signature(whole.as_deref(), targets, edits, &model, name));
        let of_global =
            remembered(|name| global_type(&analysis, whole.as_deref(), p, lang, edits, name));
        let is_function =
            remembered(|name| targets.contains_key(name) || proto::lookup(name, &model).is_some());
        let env = legalize::Env {
            signature: &of_call,
            is_function: &is_function,
            global: &of_global,
            model,
        };
        if let Some(w) = &whole {
            let held = |name: &str, at| w.structs.held_by(name, at, edits, &model);
            fs.iter_mut().for_each(|d| w.globals.apply(d, &held));
        }
        profile::time(Stage::Legalize, || {
            for (i, d) in fs.iter_mut().enumerate() {
                let own = match &whole {
                    // as the callers see it
                    Some(w) if i == 0 => w.pointers.get(&f.addr).cloned().unwrap_or_default(),
                    _ => own_pointers(p, d, lang, &analysis, &model, &|_| None),
                };
                pointers::declare(d, &own, &env);
                texts::write(d, &env, &|name| short_text(p, name));
                legalize::legalize(d, &env);
                implicit::leave_out(d, &env);
            }
        });
    }
    Ok((fs, table))
}

/// `f`, which is asked only once for each name.
fn remembered<T: Clone>(f: impl Fn(&str) -> T) -> impl Fn(&str) -> T {
    let known: RefCell<HashMap<String, T>> = RefCell::default();
    move |name| {
        if let Some(t) = known.borrow().get(name) {
            return t.clone();
        }
        let t = f(name);
        known.borrow_mut().insert(name.to_string(), t.clone());
        t
    }
}

/// The type a global variable is declared with, as far as the program says.
fn global_type(
    analysis: &Analysis,
    whole: Option<&Whole>,
    p: &Program,
    lang: &dyn Lang,
    edits: &[structs::Edit],
    name: &str,
) -> Option<ast::Ty> {
    let held = || whole?.structs.held_by(name, 0, edits, &model_for(p));
    let found = whole
        .and_then(|w| w.globals.type_of(name))
        .or_else(|| analysis.global(p, lang, name));
    match found {
        // one value, which its use as an address tells less about than the library does
        Some(t) if matches!(t, ast::Ty::Int(64)) || proto::is_pointer(&t) => {
            Some(proto::variable(name).or_else(held).unwrap_or(t))
        }
        // one of each thread, or a variable of another file
        None => (p.bin.thread_data.width(name).map(ast::Ty::Int)).or_else(|| proto::variable(name)),
        t => t,
    }
}

/// What `d` does with its pointers, and which function of the C library it is.
fn struct_facts(p: &Program, d: &ast::Function, model: &DataModel) -> structs::Facts {
    let facts = structs::facts(d, model.pointer);
    let library = model.layouts.is_some()
        && p.bin.exports.iter().any(|e| e.name == d.name)
        && proto::lookup(&d.name, model).is_some_and(|k| k.params.len() == d.params.len());
    match library {
        true => facts.of_library(&d.name),
        false => facts,
    }
}

/// The pointers in the signature of `d` as its own code tells them. `decided` is what is known
/// so far of another function of the program.
fn own_pointers(
    p: &Program,
    d: &ast::Function,
    lang: &dyn Lang,
    analysis: &Analysis,
    model: &DataModel,
    decided: &dyn Fn(u64) -> Option<proto::Proto>,
) -> Pointers {
    let targets = analysis.targets.get_or_init(|| call_targets(p, lang));
    let of_call = remembered(|name| {
        let own = targets.get(name).copied().flatten();
        let own = own.and_then(|a| p.functions.get(&a));
        match own.is_some_and(|f| f.thunk_of.is_none()) {
            true => decided(own?.addr),
            false => proto::lookup(name, model),
        }
    });
    let is_function =
        remembered(|name| targets.contains_key(name) || proto::lookup(name, model).is_some());
    let of_global = remembered(|name| analysis.global(p, lang, name));
    let mut own = pointers::signature(
        d,
        &legalize::Env {
            signature: &of_call,
            is_function: &is_function,
            global: &of_global,
            model: *model,
        },
    );
    // a library is what the catalog says its functions are
    if p.bin.exports.iter().any(|e| e.name == d.name)
        && let Some(known) = proto::lookup(&d.name, model)
        && known.params.len() == d.params.len()
        && !known.variadic
    {
        let pointer = |t: &ast::Ty| proto::is_pointer(t).then(|| t.clone());
        for (own, t) in own.1.iter_mut().zip(&known.params) {
            *own = pointer(t).or(own.take());
        }
        own.0 = pointer(&known.ret).or(own.0);
    }
    own
}

/// The aggregates that `d` and the functions it calls return through a hidden argument.
fn restore_results(p: &Program, addr: u64, lang: &dyn Lang, d: &mut ast::Function) {
    if p.bin.debug.functions.is_empty() {
        return;
    }
    let analysis = analysis(p, lang);
    let targets = analysis.targets.get_or_init(|| call_targets(p, lang));
    let own = lang.aggregate_result(p, addr);
    sret::restore(d, own.as_ref(), &|name| {
        lang.aggregate_result(p, targets.get(name).copied().flatten()?)
    });
}

/// The types of the function a call names: its own, or a library's.
fn signature(
    whole: Option<&Whole>,
    targets: &HashMap<String, Option<u64>>,
    edits: &[structs::Edit],
    model: &DataModel,
    name: &str,
) -> Option<proto::Proto> {
    let own = whole.and_then(|w| {
        let addr = targets.get(name).copied().flatten()?;
        let (ret, params, variadic) = w.signatures.get(&addr)?;
        let pointers = w.pointers.get(&addr);
        Some(proto::Proto {
            ret: w
                .structs
                .result_of(addr, ret, edits, model)
                .or_else(|| pointers?.0.clone())
                .unwrap_or_else(|| ret.clone()),
            params: params
                .iter()
                .enumerate()
                .map(|(i, (n, t))| {
                    w.structs
                        .type_of(addr, n, edits, model)
                        .or_else(|| pointers?.1.get(i)?.clone())
                        .unwrap_or_else(|| t.clone())
                })
                .collect(),
            variadic: *variadic,
        })
    });
    own.or_else(|| proto::lookup(name, model))
}

/// One C file that compiles on its own: the functions of the program, or `only` one.
pub fn standalone(
    p: &Program,
    only: Option<&Function>,
    style: TypeStyle,
    edits: &[structs::Edit],
) -> Result<String, String> {
    // the other profiles write what is only like their language
    let lang = bunkai_lang::by_id("c").ok_or("no C profile")?;
    let chosen: Vec<&Function> = match only {
        Some(f) => vec![f],
        None => p
            .functions
            .values()
            .filter(|g| g.thunk_of.is_none())
            .collect(),
    };
    // The declarations have to agree with each other, whatever the size of the program: without
    // the whole, a call does not know what the callee was declared with.
    if only.is_none() {
        begin_background(p, lang);
        while let Advance::More(..) = advance(p, lang) {}
    }
    // decided first, on the same threads
    let whole = program(p, lang);
    let done: Vec<_> = in_work_pool(|| {
        chosen
            .par_iter()
            .map(|f| catch_unwind(AssertUnwindSafe(|| with_structs(p, f, lang, edits))))
            .collect()
    });
    let mut functions = vec![];
    for (f, done) in chosen.iter().zip(done) {
        match done {
            Ok(Ok((fs, _))) => functions.extend(fs),
            _ if only.is_some() => return Err(format!("cannot decompile {}", f.name)),
            _ => {}
        }
    }
    let model = model_for(p);
    let analysis = analysis(p, lang);
    let targets = analysis.targets.get_or_init(|| call_targets(p, lang));
    // the names are asked for once for each place they are in
    let of_call = remembered(|name| signature(whole.as_deref(), targets, edits, &model, name));
    let of_global =
        remembered(|name| global_type(&analysis, whole.as_deref(), p, lang, edits, name));
    let threads: HashSet<String> = (p.bin.got_imports.values().filter(|i| i.thread))
        .map(|i| &i.name)
        .chain(p.bin.thread_data.variables.iter().map(|v| &v.name))
        .chain(p.bin.thread_data.slots.values().flatten())
        .map(|name| ast::global_name(&bunkai_llvm::ident(name)))
        .collect();
    Ok(unit::emit(
        functions,
        &of_call,
        &|name| targets.contains_key(name) || proto::lookup(name, &model).is_some(),
        &of_global,
        &|name| threads.contains(name) || name.starts_with("tls_"),
        &model,
        style,
    ))
}

/// Do the work that every function of the program shares (the structures and
/// signatures decided from all of them), so that later calls only do their own.
pub fn prepare(p: &Program, lang: &dyn Lang) {
    if p.bin.wasm.is_some() {
        return;
    }
    let _ = program(p, lang);
}

/// The module of a function and the options its decompilation needs.
fn prepared(p: &Program, f: &Function, lang: &dyn Lang) -> Result<(ParsedModule, Options), String> {
    let module = analysis(p, lang).module(p, f, lang)?;
    let o = profile::time(Stage::Options, || options(p, &module, lang));
    Ok((module, o))
}

fn decompile_module(
    p: &Program,
    lang: &dyn Lang,
    module: &[ir::Func],
    o: &Options,
) -> Vec<ast::Function> {
    profile::time(Stage::Decompile, || {
        finish(
            p,
            lang,
            module
                .iter()
                .map(|m| bunkai_decomp::decompile_func(m, o))
                .collect(),
        )
    })
}

/// Structures are shared between functions in programs of at most this many when the
/// work is done on request; beyond, each function has its own, since all of them have to
/// be decompiled to share them. In the background there is no limit, but only programs of
/// at most this many keep what was decompiled.
const SHARE_LIMIT: usize = 4000;

/// How many calls away a function hears of a pointer in the signature of another.
const HANDED_ON: usize = 4;

/// How many functions have their options decided before the next are decompiled
/// together: enough work for all cores, and few enough options to hold at once.
const CHUNK: usize = 64;

/// How far the work of [`Whole`] is.
enum Phase {
    Idle,
    Building(Box<Build>),
    Done,
}

/// What is gathered while the functions are decompiled, chunk after chunk.
struct Build {
    addrs: Vec<u64>,
    next: usize,
    /// keep each function as decompiled (the program is small enough)
    keep: bool,
    /// the functions whose calls were looked at, and what [`Analysis::unset`] will be
    looked: usize,
    unset: HashMap<String, usize>,
    pointer: u32,
    signatures: HashMap<u64, Signature>,
    pointers: HashMap<u64, Pointers>,
    /// what each function passes on, see [`texts`]
    texts: HashMap<u64, texts::Facts>,
    globals: Vec<globals::Facts>,
    facts: Vec<(u64, structs::Facts)>,
    extents: HashMap<u64, extent::Facts>,
    used: HashSet<String>,
    plain: HashMap<u64, Vec<ast::Function>>,
}

/// The threads that work out the whole program, apart from the global pool.
fn work_pool() -> &'static rayon::ThreadPool {
    static POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    POOL.get_or_init(|| {
        crate::deep::pool()
            .thread_name(|i| format!("bunkai-whole-{i}"))
            .build()
            .expect("a thread pool")
    })
}

/// Run `f` on the threads of the work's own pool, and wait for it without taking up other work.
/// A rayon worker that waits for another pool takes up tasks of its own pool meanwhile, so the
/// wait is made on a thread of the standard library.
fn in_work_pool<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    std::thread::scope(|s| {
        s.spawn(|| work_pool().install(f))
            .join()
            .unwrap_or_else(|e| std::panic::resume_unwind(e))
    })
}

/// How far [`advance`] got.
pub enum Advance {
    /// functions done of the total
    More(usize, usize),
    Done,
}

/// What the whole program says, worked out once from all of its functions. In the
/// background mode this is what is ready, and nothing before.
fn program(p: &Program, lang: &dyn Lang) -> Option<Arc<Whole>> {
    let analysis = analysis(p, lang);
    let large = analysis.large.get_or_init(|| {
        let own = p.functions.values().filter(|g| g.thunk_of.is_none());
        own.count() > SHARE_LIMIT
    });
    if !large && !analysis.background.load(Ordering::SeqCst) {
        while analysis.ready.get().is_none() {
            if let Advance::Done = analysis.advance(p, lang, false) {
                break;
            }
        }
    }
    analysis.ready.get().cloned()
}

/// Make the whole program's work in the background from now on: requests do without it
/// until [`advance`] has brought it to the end.
pub fn begin_background(p: &Program, lang: &dyn Lang) {
    analysis(p, lang).background.store(true, Ordering::SeqCst);
}

/// Do one chunk of the work that [`begin_background`] left to the caller.
pub fn advance(p: &Program, lang: &dyn Lang) -> Advance {
    analysis(p, lang).advance(p, lang, true)
}

impl Analysis {
    /// How many bytes the global variable `name` has at most. `None`: there is no such variable.
    fn extent(&self, p: &Program, name: &str) -> Option<u64> {
        let places = self.places.get_or_init(|| {
            let mut starts: Vec<u64> = p.labels.keys().chain(p.functions.keys()).copied().collect();
            starts.extend(p.bin.sections.iter().map(|s| s.addr + s.size));
            starts.sort_unstable();
            let next = |a: u64| {
                let i = starts.partition_point(|&s| s <= a);
                starts.get(i).map_or(0, |n| n - a)
            };
            let mut places: HashMap<String, u64> = p
                .labels
                .iter()
                .filter(|(a, _)| !p.functions.contains_key(a))
                .map(|(&a, l)| (ast::global_name(&bunkai_llvm::ident(l)), next(a)))
                .collect();
            // the symbol table knows better than the next label
            for s in p.bin.symbols.iter().filter(|s| s.size > 0) {
                if let Some(l) = p.labels.get(&s.addr) {
                    let name = ast::global_name(&bunkai_llvm::ident(l));
                    if let Some(n) = places.get_mut(&name) {
                        *n = s.size;
                    }
                }
            }
            places
        });
        if let Some(&n) = places.get(name) {
            return Some(n);
        }
        if let Some(n) = p.bin.thread_data.extent(name) {
            return Some(n);
        }
        // a place without a label (see `global` of the lifter)
        let a = u64::from_str_radix(name.strip_prefix("g_")?, 16).ok()?;
        let s = p
            .bin
            .sections
            .iter()
            .find(|s| (s.addr..s.addr + s.size).contains(&a))?;
        let end = s.addr + s.size;
        let next = p
            .labels
            .keys()
            .filter(|&&l| l > a)
            .min()
            .map_or(end, |&l| l.min(end));
        Some(next - a)
    }

    /// The type of the global variable a program prints as `name`, if it has a known width.
    fn global(&self, p: &Program, lang: &dyn Lang, name: &str) -> Option<ast::Ty> {
        let widths = self.globals.get_or_init(|| {
            if !lang.typed_globals() {
                return HashMap::new();
            }
            bunkai_llvm::globals::widths(p)
                .iter()
                .map(|(a, &bits)| {
                    let name = match p.labels.get(a) {
                        Some(l) => ast::global_name(&bunkai_llvm::ident(l)),
                        None => format!("g_{a:x}"),
                    };
                    (name, bits)
                })
                .collect()
        });
        widths
            .get(&ast::global_name(name))
            .map(|&b| ast::Ty::Int(b))
    }

    /// The arguments that the calls in the functions at `addrs` leave unset.
    fn unset_in(&self, p: &Program, lang: &dyn Lang, addrs: &[u64]) -> Vec<(String, usize)> {
        // there, an integer argument is unset where the callee takes a floating-point one
        let positional = lang.abi(p).positional();
        let found: Vec<Vec<(String, usize)>> = in_work_pool(|| {
            addrs
                .par_iter()
                .filter_map(|a| p.functions.get(a))
                .filter_map(|f| {
                    let of = || self.module(p, f, lang).ok();
                    let module = catch_unwind(AssertUnwindSafe(of)).ok()??;
                    let unset = module.iter().flat_map(bunkai_decomp::unset_arguments);
                    Some(unset.map(|(n, k)| (n.to_string(), k)).collect())
                })
                .collect()
        });
        if positional {
            return vec![];
        }
        found.into_iter().flatten().collect()
    }

    /// The string literals: the same for every function, made once.
    fn literals(&self, p: &Program, lang: &dyn Lang) -> &Literals {
        self.strings.get_or_init(|| {
            let mut strings = HashMap::new();
            let mut addrs = HashMap::new();
            for s in p.strings.iter().filter(|_| lang.c_strings()) {
                let n = match p.labels.get(&s.addr) {
                    Some(l) => bunkai_llvm::ident(l),
                    None => format!("g_{:x}", s.addr),
                };
                let Some(text) = literal(p, lang, s) else {
                    continue;
                };
                strings.insert(n, text.clone());
                addrs.insert(s.addr, text);
            }
            (Arc::new(strings), Arc::new(addrs))
        })
    }

    /// The parameters and results of 32 bits, from all functions at `addrs`.
    fn narrow(&self, p: &Program, lang: &dyn Lang, addrs: &[u64]) -> bunkai_decomp::narrow::Narrow {
        // the other languages say the types themselves
        if lang.id() != "c" {
            return Default::default();
        }
        let modules: Vec<ParsedModule> = addrs
            .iter()
            .filter_map(|a| p.functions.get(a))
            .filter_map(|f| {
                let of = || self.module(p, f, lang).ok();
                catch_unwind(AssertUnwindSafe(of)).ok()?
            })
            .collect();
        let functions: Vec<&ir::Func> = modules.iter().filter_map(|m| m.first()).collect();
        let sign_extends = matches!(p.bin.info.arch, Arch::RiscV64);
        let unique = |name: &str| self.by_name.contains_key(name);
        let (strings, addrs) = self.literals(p, lang);
        let world = bunkai_decomp::narrow::World {
            model: &model_for(p),
            sign_extends,
            floats_in_ints: float_varargs_in_ints(p, lang),
            text: &|v| {
                let named = match v {
                    ir::Value::Global(g) => strings.get(g),
                    _ => None,
                };
                let at = structure::address(v);
                let known = named.or_else(|| addrs.get(&at?));
                known.cloned().or_else(|| text(p, at?))
            },
        };
        bunkai_decomp::narrow::solve(&functions, &unique, &world)
    }

    /// Tell the pointers in the signatures to the functions that call them, whose own then
    /// may be pointers too: `f(p)` gives `p` to `g(char *)`.
    fn hand_on(
        &self,
        p: &Program,
        lang: &dyn Lang,
        plain: &HashMap<u64, Vec<ast::Function>>,
        signatures: &HashMap<u64, Signature>,
        pointers: &mut HashMap<u64, Pointers>,
    ) {
        if lang.id() != "c" {
            return;
        }
        let model = model_for(p);
        let targets = self.targets.get_or_init(|| call_targets(p, lang));
        // what each function calls, of those whose signature may still say more
        let address = |t: &ast::Ty| *t == ast::Ty::Ptr || t.bits() == model.pointer;
        let callees: Vec<(u64, &ast::Function, HashSet<u64>)> = plain
            .iter()
            .filter_map(|(addr, fs)| {
                let d = fs.first()?;
                let some = address(&d.ret) || d.params.iter().any(|(_, t)| address(t));
                let mut called = HashSet::new();
                let mut call = |e: &ast::Expr| {
                    if let ast::Expr::Call { callee, .. } = e
                        && let ast::Expr::Global(name) = &**callee
                    {
                        called.extend(targets.get(name).copied().flatten());
                    }
                };
                for s in d.body.iter().filter(|_| some) {
                    s.walk(&mut |s| s.each_expr_shallow(&mut |e| e.walk(&mut call)));
                }
                (!called.is_empty()).then_some((*addr, d, called))
            })
            .collect();
        let mut news: HashSet<u64> = pointers.keys().copied().collect();
        for _ in 0..HANDED_ON {
            let decided = |addr: u64| {
                let (ret, params) = pointers.get(&addr)?;
                let (plain, own, variadic) = signatures.get(&addr)?;
                let params = own.iter().enumerate().map(|(i, (_, t))| {
                    let known = params.get(i).cloned().flatten();
                    known.unwrap_or_else(|| t.clone())
                });
                Some(proto::Proto {
                    ret: ret.clone().unwrap_or_else(|| plain.clone()),
                    params: params.collect(),
                    variadic: *variadic,
                })
            };
            let found: Vec<(u64, Pointers)> = in_work_pool(|| {
                callees
                    .par_iter()
                    .filter(|(.., called)| called.iter().any(|c| news.contains(c)))
                    .filter_map(|(addr, d, _)| {
                        let of = || own_pointers(p, d, lang, self, &model, &decided);
                        Some((*addr, catch_unwind(AssertUnwindSafe(of)).ok()?))
                    })
                    .collect()
            });
            news.clear();
            for (addr, (ret, params)) in found {
                let own = pointers.entry(addr).or_default();
                own.1.resize(params.len().max(own.1.len()), None);
                let new = std::iter::once(ret).chain(params);
                for (old, new) in std::iter::once(&mut own.0).chain(&mut own.1).zip(new) {
                    // what its own code says stays
                    if new.is_some() && matches!(old, None | Some(ast::Ty::Ptr)) && *old != new {
                        *old = new;
                        news.insert(addr);
                    }
                }
            }
            if news.is_empty() {
                break;
            }
        }
    }

    /// One step of the work: the first sets it up, and each next decompiles a chunk of
    /// functions on all cores.
    fn advance(&self, p: &Program, lang: &dyn Lang, background: bool) -> Advance {
        let mut phase = self.whole.lock().unwrap_or_else(PoisonError::into_inner);
        if let Phase::Idle = *phase {
            let mut addrs: Vec<u64> = p
                .functions
                .values()
                .filter(|g| g.thunk_of.is_none())
                .map(|g| g.addr)
                .collect();
            if addrs.len() > SHARE_LIMIT && !background {
                return Advance::Done;
            }
            // the order of the functions decides what is decided first
            addrs.sort_unstable();
            let keep = addrs.len() <= SHARE_LIMIT;
            *phase = Phase::Building(Box::new(Build {
                addrs,
                next: 0,
                keep,
                looked: 0,
                unset: HashMap::new(),
                pointer: model_for(p).pointer,
                signatures: HashMap::new(),
                pointers: HashMap::new(),
                texts: HashMap::new(),
                globals: vec![],
                facts: vec![],
                extents: HashMap::new(),
                used: HashSet::new(),
                plain: HashMap::new(),
            }));
        }
        let Phase::Building(b) = &mut *phase else {
            return Advance::Done;
        };
        let total = b.addrs.len();
        // the modules of a larger program do not all fit in memory, and the arguments are
        // looked at before any function is decompiled
        if b.keep && b.looked < total {
            let end = (b.looked + CHUNK).min(total);
            for (name, k) in self.unset_in(p, lang, &b.addrs[b.looked..end]) {
                b.unset
                    .entry(name)
                    .and_modify(|n| *n = k.min(*n))
                    .or_insert(k);
            }
            b.looked = end;
            if end == total {
                let _ = self.unset.set(std::mem::take(&mut b.unset));
                // counted without them
                self.arities.lock().unwrap().clear();
                let _ = self.narrow.set(Arc::new(self.narrow(p, lang, &b.addrs)));
            }
            return Advance::More(end / 2, total);
        }
        if b.next < total {
            let end = (b.next + CHUNK).min(total);
            let chunk: Vec<&Function> = b.addrs[b.next..end]
                .iter()
                .filter_map(|a| p.functions.get(a))
                .collect();
            b.next = end;
            // LLVM takes most of the time and each function is independent: all cores. The
            // pool is the work's own: a thread of the global pool that waits here, with the lock
            // of the whole held, would take up a task that asks for the whole, and wait for itself.
            in_work_pool(|| {
                chunk.par_iter().for_each(|f| {
                    let _ = catch_unwind(AssertUnwindSafe(|| self.module(p, f, lang)));
                });
            });
            // what a callee takes is the same whoever asks first (see `Arities`)
            let jobs: Vec<_> = in_work_pool(|| {
                chunk
                    .par_iter()
                    .map(|f| {
                        catch_unwind(AssertUnwindSafe(|| prepared(p, f, lang)))
                            .ok()
                            .and_then(Result::ok)
                    })
                    .collect()
            });
            let model = model_for(p);
            let done: Vec<Option<(Vec<ast::Function>, Pointers)>> = in_work_pool(|| {
                jobs.into_par_iter()
                    .map(|job| {
                        let (module, o) = job?;
                        catch_unwind(AssertUnwindSafe(|| {
                            let fs = decompile_module(p, lang, &module, &o);
                            // only C is written with these types
                            let own = fs
                                .first()
                                .filter(|_| lang.id() == "c")
                                .map(|d| own_pointers(p, d, lang, self, &model, &|_| None));
                            (fs, own.unwrap_or_default())
                        }))
                        .ok()
                    })
                    .collect()
            });
            for (f, fs) in chunk.iter().zip(done) {
                let Some((fs, own)) = fs else { continue };
                let Some(d) = fs.first() else { continue };
                if own.0.is_some() || own.1.iter().any(Option::is_some) {
                    b.pointers.insert(f.addr, own);
                }
                b.signatures
                    .insert(f.addr, (d.ret.clone(), d.params.clone(), d.variadic));
                b.facts.push((f.addr, struct_facts(p, d, &model)));
                b.extents.insert(f.addr, extent::facts(d, &model));
                // only C is written with these types
                if lang.id() == "c" {
                    b.globals.push(globals::facts(d));
                    b.texts.insert(f.addr, texts::facts(d));
                }
                used_results(d, &mut b.used);
                if b.keep {
                    b.plain.insert(f.addr, fs);
                }
            }
            if !b.keep {
                // the modules of a large program do not all fit in memory
                let mut modules = self.modules.lock().unwrap();
                if modules.len() > SHARE_LIMIT {
                    modules.clear();
                }
            }
            if b.next < total {
                let looked = if b.keep { total } else { b.next };
                return Advance::More(b.next.midpoint(looked), total);
            }
        }
        let Phase::Building(b) = std::mem::replace(&mut *phase, Phase::Idle) else {
            unreachable!()
        };
        let Build {
            pointer,
            mut signatures,
            mut pointers,
            texts,
            globals,
            facts,
            extents,
            used,
            plain,
            ..
        } = *b;
        let targets = self.targets.get_or_init(|| call_targets(p, lang));
        for (addr, k) in texts::solve(&texts, &|name| targets.get(name).copied().flatten()) {
            let Some((_, params, _)) = signatures.get(&addr) else {
                continue;
            };
            let address = |t: &ast::Ty| match t {
                ast::Ty::Ptr => true,
                ast::Ty::Int(b) | ast::Ty::UInt(b) => *b == pointer,
                _ => false,
            };
            if params.get(k).is_some_and(|p| address(&p.1)) {
                let own = &mut pointers.entry(addr).or_default().1;
                own.resize(params.len().max(own.len()), None);
                if own[k].as_ref().is_none_or(address) {
                    own[k] = Some(ast::Ty::Other("char *".into()));
                }
            }
        }
        self.hand_on(p, lang, &plain, &signatures, &mut pointers);
        let mut valued = HashSet::new();
        for addr in used
            .iter()
            .filter_map(|n| targets.get(n).copied().flatten())
        {
            if let Some((ret, ..)) = signatures.get_mut(&addr)
                && *ret == ast::Ty::Void
            {
                *ret = ast::Ty::Int(64);
                valued.insert(addr);
            }
        }
        let extents = extent::solve(
            &extents,
            &|name| own_target(targets, name),
            &exported_names(p),
        );
        let structs = profile::time(Stage::Structs, || {
            let resolve = |name: &str| targets.get(name).copied().flatten();
            let model = model_for(p);
            let mut table = structs::solve(&facts, &resolve, &model);
            table.enlarge(&facts, &extents, &resolve, &model);
            table
        });
        let whole = Arc::new(Whole {
            extents,
            structs: Arc::new(structs),
            signatures,
            pointers,
            globals: globals::solve(globals, &|name| {
                Some((self.extent(p, name)?, self.global(p, lang, name)))
            }),
            valued,
            plain,
        });
        let _ = self.ready.set(whole);
        *phase = Phase::Done;
        Advance::Done
    }
}

/// The functions `d` calls for their result.
fn used_results(d: &ast::Function, used: &mut HashSet<String>) {
    for s in &d.body {
        s.walk(&mut |x| {
            x.each_expr_shallow(&mut |e| {
                // a call that is a statement of its own drops what it returns
                let dropped = matches!(x, ast::Stmt::Expr(_) | ast::Stmt::Defer(_))
                    .then_some(e as *const ast::Expr);
                e.walk(&mut |y| {
                    if let ast::Expr::Call { callee, .. } = y
                        && let ast::Expr::Global(g) = &**callee
                        && dropped != Some(y as *const ast::Expr)
                    {
                        used.insert(g.clone());
                    }
                });
            });
        });
    }
}

/// Is a function one that the program gives to others?
fn exported_names(p: &Program) -> impl Fn(&str) -> bool {
    remembered(|name| p.bin.exports.iter().any(|e| e.name == name))
}

/// The function of the program that a call names, `u64::MAX` for one of several.
fn own_target(targets: &HashMap<String, Option<u64>>, name: &str) -> Option<u64> {
    targets.get(name).map(|t| t.unwrap_or(u64::MAX))
}

/// The name a call is printed with -> the function it reaches (`None`: more than one).
fn call_targets(p: &Program, lang: &dyn Lang) -> HashMap<String, Option<u64>> {
    let analysis = analysis(p, lang);
    let names = demangled(p, lang);
    let mut targets: HashMap<String, Option<u64>> = HashMap::new();
    for g in p.functions.values() {
        // the structurer writes every other character of a symbol as `_`
        let printed = c_ident(&g.name);
        let reaches = match &g.thunk_of {
            // a jump to a function of this binary
            Some(t) => analysis.by_name.get(&bunkai_llvm::ident(t)).copied(),
            None => Some(g.addr),
        };
        let Some(reaches) = reaches else { continue };
        let printed = names.get(&printed).cloned().unwrap_or(printed);
        targets
            .entry(printed)
            .and_modify(|a| *a = a.filter(|&a| a == reaches))
            .or_insert(Some(reaches));
    }
    targets
}

/// A decompiled function as text.
pub struct Rendered {
    pub functions: Vec<ast::Function>,
    /// the structures the output's are among
    pub structs: Arc<structs::Table>,
    pub text: String,
    /// the machine address each line was made from
    pub lines: Vec<Option<u64>>,
}

/// Is this a program of JVM bytecode, which has its own decompiler?
pub fn is_java(p: &Program) -> bool {
    matches!(
        p.bin.info.arch,
        bunkai_core::Arch::Jvm | bunkai_core::Arch::Dalvik
    )
}

/// Decompile and print: pseudo-C in `style`, or Java for bytecode. `renamed` gives
/// the user's names, which only the Java output needs here (the UI maps those of C),
/// and `edits` what the user said about structures.
pub fn render(
    p: &Program,
    f: &Function,
    lang: &dyn Lang,
    style: TypeStyle,
    renamed: &(dyn Fn(u64) -> Option<String> + Sync),
    edits: &[structs::Edit],
) -> Result<Rendered, String> {
    let r = route::source(p, f, lang, style, renamed, edits)?;
    Ok(Arc::try_unwrap(r).unwrap_or_else(|r| Rendered {
        functions: r.functions.clone(),
        structs: Arc::clone(&r.structs),
        text: r.text.clone(),
        lines: r.lines.clone(),
    }))
}

/// What a language adds to the structured output: readable symbol names, then its idioms.
pub fn finish(p: &Program, lang: &dyn Lang, mut fs: Vec<ast::Function>) -> Vec<ast::Function> {
    for d in &mut fs {
        show_names(p, lang, d);
        lang.rewrite(p, d);
    }
    fs
}

/// Write the function and the symbols it mentions with the names of the language.
pub fn show_names(p: &Program, lang: &dyn Lang, d: &mut ast::Function) {
    let names = demangled(p, lang);
    if names.is_empty() {
        return;
    }
    if let Some(n) = names.get(&d.name) {
        d.name = n.clone();
    }
    for st in &mut d.body {
        st.each_expr_mut(&mut |e| {
            e.walk_mut(&mut |x| {
                if let ast::Expr::Global(g) = x
                    && let Some(n) = names.get(g)
                {
                    *g = n.clone();
                }
                // a global variable of known width (see `bunkai_decomp::ast::Expr::AddrOf`)
                if let ast::Expr::AddrOf(v) = x
                    && let ast::Expr::Name(g) = &mut **v
                    && let Some(n) = names.get(g)
                {
                    *g = ast::global_name(n);
                }
            });
        });
    }
}

/// C identifier of a symbol as the decompiler first prints it -> the one its language reads as.
///
/// Worked out once per program: demangling every symbol for each function made
/// the decompilation of a program quadratic in its number of functions.
pub fn demangled(p: &Program, lang: &dyn Lang) -> Arc<HashMap<String, String>> {
    let names = &analysis(p, lang).names;
    Arc::clone(names.get_or_init(|| Arc::new(demangle_all(p, lang))))
}

fn demangle_all(p: &Program, lang: &dyn Lang) -> HashMap<String, String> {
    let wasm = p.bin.wasm.is_some();
    // the readable name, and whether another symbol could have the same
    let shown = |l: &str| -> Option<(String, bool)> {
        if let Some(d) = lang.code_name(l) {
            return Some((display_ident(lang, &d), lang.overloaded_names()));
        }
        // a WebAssembly module can hold names that the linker already demangled
        let d = bunkai_lang::readable_path(l).filter(|_| wasm)?;
        Some((display_ident(lang, &d), true))
    };
    let names: Vec<_> = p
        .labels
        .iter()
        .map(|(addr, l)| (addr, l, c_ident(l), shown(l)))
        .collect();
    let mut uses: HashMap<&str, usize> = HashMap::new();
    for (_, _, raw, shown) in &names {
        let name = shown.as_ref().map_or(raw, |(name, _)| name);
        *uses.entry(name).or_default() += 1;
    }
    let mut all = HashMap::new();
    for (addr, label, raw, shown) in &names {
        let Some((shown, ambiguous)) = shown else {
            continue;
        };
        let name = if *ambiguous && uses[shown.as_str()] > 1 {
            format!("{shown}_{addr:x}")
        } else {
            shown.clone()
        };
        // the decompiler of WebAssembly keeps more of a symbol than the native one does
        if wasm {
            all.insert(bunkai_llvm::ident(label), name.clone());
        }
        all.insert(raw.clone(), name);
    }
    all
}

/// The identifier that decompiled code has for a symbol.
pub fn shown_ident(p: &Program, lang: &dyn Lang, symbol: &str) -> String {
    let raw = c_ident(symbol);
    demangled(p, lang).get(&raw).cloned().unwrap_or(raw)
}

fn display_ident(lang: &dyn Lang, name: &str) -> String {
    if lang.qualified_symbols() {
        name.split("::").map(c_ident).collect::<Vec<_>>().join("::")
    } else {
        c_ident(name)
    }
}

/// Identifier as the C output prints it.
pub fn c_ident(name: &str) -> String {
    bunkai_decomp::structure::ast_name(name)
}

/// The C data model a binary was most likely compiled for, from its format and architecture.
/// 64-bit Windows is LLP64 (`long` stays 32 bits), other 64-bit targets LP64, the rest ILP32;
/// plain `char` is unsigned on ARM (except Apple and Windows), PowerPC and RISC-V.
/// The newest glibc release that the symbol versions a binary needs name
/// (`GLIBC_2.33` -> 2.33.0). The binary was linked with that release or a later one,
/// so this is a lower bound; `GLIBC_PRIVATE` and the other libraries' versions are
/// not releases.
pub fn glibc_version(symbol_versions: &[String]) -> Option<(u16, u16, u16)> {
    symbol_versions
        .iter()
        .filter_map(|v| {
            let mut parts = v.strip_prefix("GLIBC_")?.split('.');
            let major = parts.next()?.parse().ok()?;
            let minor = parts.next()?.parse().ok()?;
            let patch = match parts.next() {
                Some(p) => p.parse().ok()?,
                None => 0,
            };
            parts.next().is_none().then_some((major, minor, patch))
        })
        .max()
}

/// The catalog layouts that a binary uses, from the C library it is linked with.
/// Mach-O names libSystem. On ELF, `libc.so.6` is glibc (in the version
/// that its symbol versions call for), `libc.musl-<arch>.so.1` is musl (which has no
/// symbol versions, so the newest build of the catalog is taken).
pub fn layouts_for(
    format: bunkai_core::Format,
    arch: bunkai_core::Arch,
    libraries: &[String],
    symbol_versions: &[String],
) -> Option<Layouts> {
    use bunkai_core::{Arch, Format};
    let arch = match arch {
        Arch::X86_64 => "x86_64",
        Arch::Arm64 => "arm64",
        Arch::RiscV64 => "riscv64",
        _ => return None,
    };
    if format == Format::MachO {
        return libraries
            .iter()
            .any(|l| {
                matches!(
                    l.as_str(),
                    "/usr/lib/libSystem.B.dylib" | "libSystem.B.dylib"
                )
            })
            .then(|| Layouts::new("darwin", arch));
    }
    if format != Format::Elf {
        return None;
    }
    // glibc itself needs its loader only
    let glibc = |l: &String| l == "libc.so.6" || l.starts_with("ld-linux");
    if libraries.iter().any(glibc) {
        Some(Layouts::new("glibc", arch).with_version(glibc_version(symbol_versions)))
    } else if libraries.iter().any(|l| l.starts_with("libc.musl-")) {
        Some(Layouts::new("musl", arch))
    } else {
        None
    }
}

/// The data model of a program, from what its file says.
///
/// The format and the architecture decide it ([ADR-0009]); the evidence below corrects
/// the cases they get wrong:
/// - an ELF file says its word size in its class, which the architecture does not: x32
///   (`-mx32`, x86-64 code with 32-bit `long` and pointers), AArch64 ILP32 and MIPS n32
///   are ILP32;
/// - a 64-bit PE file that imports the POSIX layer of Cygwin or MSYS2 is LP64, not LLP64
///   (`wchar_t` stays 16 bits). MinGW-w64 keeps the Windows ABI, so it is LLP64 as well.
///
/// [ADR-0009]: ../../../docs/adr/0009-decide-the-data-model-from-format-and-arch.md
pub fn model_for(p: &Program) -> DataModel {
    use bunkai_core::{Arch, Format, PeEnvironment};
    let i = &p.bin.info;
    let windows = i.format == Format::Pe;
    let bits = if i.format == Format::Elf {
        i.bits
    } else {
        i.arch.default_bits().unwrap_or(i.bits)
    };
    let cygwin = windows && p.bin.toolchain.pe_environment(&i.libraries) == PeEnvironment::Cygwin;
    let m = match (bits, windows, cygwin) {
        (64, true, false) => DataModel::LLP64,
        (64, true, true) => DataModel {
            wchar: 2,
            ..DataModel::LP64
        },
        (64, false, _) => DataModel::LP64,
        (_, true, _) => DataModel {
            wchar: 2,
            ..DataModel::ILP32
        },
        _ => DataModel::ILP32,
    };
    let layouts = if i.format == Format::MachO || p.bin.toolchain.is_linux_elf() {
        layouts_for(i.format, i.arch, &i.libraries, &p.bin.symbol_versions)
    } else {
        None
    };
    let m = DataModel { layouts, ..m };
    m.with_char_signed(match i.arch {
        Arch::Arm | Arch::Thumb | Arch::Arm64 => windows || i.format == Format::MachO,
        Arch::Ppc | Arch::Ppc64 | Arch::RiscV32 | Arch::RiscV64 => false,
        _ => true,
    })
}

/// The type spelling to use: `choice` is `None` (detect), `"fixed"` (`int32_t` ...) or a model name.
pub fn style_for(p: &Program, choice: Option<&str>) -> Result<TypeStyle, String> {
    let auto = model_for(p);
    match choice
        .map(str::trim)
        .filter(|c| !c.is_empty() && *c != "auto")
    {
        None => Ok(TypeStyle::Native(auto)),
        Some("fixed") => Ok(TypeStyle::Fixed),
        Some(n) => DataModel::by_name(n)
            .map(|m| TypeStyle::Native(m.with_char_signed(auto.char_signed)))
            .ok_or_else(|| {
                format!("unknown data model `{n}` (auto, fixed, lp64, llp64, ilp32, ip16l32)")
            }),
    }
}

/// Pseudo-C of the functions and, for each line of it, the machine address it was made from.
pub fn line_addrs(
    f: &Function,
    fs: &[ast::Function],
    style: TypeStyle,
) -> (String, Vec<Option<u64>>) {
    bunkai_decomp::with_style(style, || line_addrs_now(f, fs))
}

fn native_line_addrs(
    f: &Function,
    fs: &[ast::Function],
    style: TypeStyle,
) -> (String, Vec<Option<u64>>) {
    bunkai_decomp::with_style(style, || {
        line_addrs_now(f, fs.iter().map(bunkai_rewrite::rewrite))
    })
}

fn line_addrs_now(
    f: &Function,
    fs: impl IntoIterator<Item: Borrow<ast::Function>>,
) -> (String, Vec<Option<u64>>) {
    let base = f.blocks.iter().map(|b| b.start).min().unwrap_or(f.addr);
    let (mut text, mut map) = (String::new(), vec![]);
    for (k, d) in fs.into_iter().enumerate() {
        if k > 0 {
            text.push('\n');
            map.push(None);
        }
        let (t, m) = d.borrow().to_c_mapped();
        text.push_str(&t);
        map.extend(m.into_iter().map(|l| l.map(|l| base + l as u64 - 1)));
    }
    (text, map)
}

/// How far down the call graph a callee's argument count is worked out (below that, a callee's
/// argument count is unknown and every argument handed to it counts as a use).
const ARITY_DEPTH: u32 = 4;

/// Argument counts of functions, worked out from their own bodies: a parameter only counts when
/// something uses it, and handing it to a callee that takes fewer arguments is no use.
///
/// The count of a function at a depth depends on nothing but the program, so the results are
/// shared between functions (`Analysis::arities`) without the order of the calls, or of the
/// threads, changing any. Recursion ends at the depth alone: a result that depended on which
/// function the work started from (a cycle cut where it was reached) could not be shared.
struct Arities<'a> {
    p: &'a Program,
    lang: &'a dyn Lang,
    analysis: &'a Analysis,
    model: DataModel,
}

impl Arities<'_> {
    /// What a call to the function `name` of the binary passes, if that takes a variable number
    /// of arguments.
    fn variadic(&self, name: &str, depth: u32) -> Option<bunkai_decomp::Variadic> {
        let addr = self.analysis.by_name.get(name)?;
        let g = self.p.functions.get(addr)?;
        if depth == 0 || va_list(self.p, self.lang).is_none() {
            return None;
        }
        let ms = self.analysis.module(self.p, g, self.lang).ok()?;
        let m = ms.iter().find(|m| m.name == name)?;
        bunkai_decomp::variadic(m, &|callee| self.variadic(callee, depth - 1))
    }

    fn of(&self, name: &str, depth: u32) -> Option<usize> {
        if let Some(n) = self.lang.known_arity(name) {
            return Some(n);
        }
        let Some(g) = self
            .analysis
            .by_name
            .get(name)
            .and_then(|addr| self.p.functions.get(addr))
        else {
            // not part of the binary: a library function we know the prototype of (where each
            // argument has a position, the floating-point ones take theirs)
            let positional = self.lang.abi(self.p).positional();
            return bunkai_decomp::proto::lookup(name, &self.model).map(|p| match positional {
                true => p.params.len(),
                false => p.int_params(),
            });
        };
        if depth == 0 {
            // too deep to look at: what the binary says, if anything (an upper bound, better
            // than nothing for a chain of wrappers that pass their arguments on unchanged)
            return self.analysis.caps.get(&g.addr).copied();
        }
        let key = (name.to_string(), depth);
        if let Some(v) = self.analysis.arities.lock().unwrap().get(&key) {
            return *v;
        }
        let r = (|| {
            let ms = self.analysis.module(self.p, g, self.lang).ok()?;
            let m = ms.iter().find(|m| m.name == name)?;
            let known: HashMap<String, usize> = m
                .callees()
                .into_iter()
                .filter_map(|c| self.of(&c, depth - 1).map(|n| (c, n)))
                .collect();
            let n = bunkai_decomp::arity_in(
                m,
                &bunkai_decomp::ArityEnv {
                    known: &|c| known.get(c).copied(),
                    passed_along: self.analysis.passed_along(name, self.lang),
                },
            );
            Some(
                n.min(
                    self.analysis
                        .caps
                        .get(&g.addr)
                        .copied()
                        .unwrap_or(usize::MAX),
                ),
            )
        })();
        // threads that got here together computed the same value
        self.analysis.arities.lock().unwrap().insert(key, r);
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_display_maps_a_backward_jump_condition_to_the_loop_footer() {
        use ast::{Expr, Stmt};

        let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples/hello_x64.elf");
        let p = crate::analyze_file(file, &bunkai_core::LoadOptions::default()).unwrap();
        let f = p.functions.values().find(|f| f.name == "fib").unwrap();
        let base = f.blocks.iter().map(|b| b.start).min().unwrap();
        let mut insns = f.insns();
        let label = insns.next().unwrap().addr;
        let work = insns.next().unwrap().addr;
        let condition = insns.next().unwrap().addr;
        let jump = insns.next().unwrap().addr;
        let after = insns.next().unwrap().addr;
        let loc = |addr| Stmt::Loc(u32::try_from(addr - base + 1).unwrap());
        let functions = [ast::Function {
            name: "fib".into(),
            ret: ast::Ty::Void,
            params: vec![],
            variadic: false,
            locals: vec![],
            slots: vec![],
            body: vec![
                loc(label),
                Stmt::Label("head".into()),
                loc(work),
                Stmt::Assign("value".into(), Expr::Int(1)),
                loc(condition),
                Stmt::If {
                    cond: Expr::Var("again".into()),
                    then: vec![loc(jump), Stmt::Goto("head".into())],
                    els: vec![],
                },
                Stmt::Comment("after loop".into()),
                loc(after),
                Stmt::Return(None),
            ],
            structs: vec![],
            reaches: Default::default(),
        }];
        let (original, original_addrs) = line_addrs(f, &functions, TypeStyle::Fixed);
        let original_rows: Vec<_> = original
            .lines()
            .map(str::trim)
            .zip(original_addrs)
            .collect();
        assert!(original_rows.contains(&("head:", Some(label))));
        assert!(original_rows.contains(&("if (again) {", Some(condition))));
        assert!(original_rows.contains(&("goto head;", Some(jump))));

        let (text, addrs) = native_line_addrs(f, &functions, TypeStyle::Fixed);
        assert_eq!(text.lines().count(), addrs.len());
        assert_eq!(
            text.lines().map(str::trim).zip(addrs).collect::<Vec<_>>(),
            [
                ("void fib(void) {", None),
                ("do {", None),
                ("value = 1;", Some(work)),
                ("} while (again);", Some(condition)),
                ("/* after loop */", None),
                ("return;", Some(after)),
                ("}", None),
            ]
        );
    }

    #[test]
    fn native_display_keeps_addresses_when_a_forward_jump_becomes_an_if() {
        use ast::{Expr, Stmt};

        let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples/hello_x64.elf");
        let p = crate::analyze_file(file, &bunkai_core::LoadOptions::default()).unwrap();
        let f = p.functions.values().find(|f| f.name == "fib").unwrap();
        let base = f.blocks.iter().map(|b| b.start).min().unwrap();
        let mut insns = f.insns();
        let condition = insns.next().unwrap().addr;
        let jump = insns.next().unwrap().addr;
        let work = insns.next().unwrap().addr;
        let label = insns.next().unwrap().addr;
        let after = insns.next().unwrap().addr;
        let loc = |addr| Stmt::Loc(u32::try_from(addr - base + 1).unwrap());
        let functions = [ast::Function {
            name: "fib".into(),
            ret: ast::Ty::Void,
            params: vec![],
            variadic: false,
            locals: vec![],
            slots: vec![],
            body: vec![
                loc(condition),
                Stmt::If {
                    cond: Expr::Var("skip".into()),
                    then: vec![loc(jump), Stmt::Goto("done".into())],
                    els: vec![],
                },
                Stmt::Comment("unmapped".into()),
                loc(work),
                Stmt::Assign("value".into(), Expr::Int(1)),
                loc(label),
                Stmt::Label("done".into()),
                Stmt::Comment("after guard".into()),
                loc(after),
                Stmt::Return(None),
            ],
            structs: vec![],
            reaches: Default::default(),
        }];
        let (original, original_addrs) = line_addrs(f, &functions, TypeStyle::Fixed);
        assert!(
            original
                .lines()
                .map(str::trim)
                .zip(original_addrs)
                .any(|row| row == ("goto done;", Some(jump)))
        );
        let (text, addrs) = native_line_addrs(f, &functions, TypeStyle::Fixed);
        assert_eq!(text.lines().count(), addrs.len());
        let lines: Vec<_> = text.lines().map(str::trim).zip(addrs).collect();
        assert_eq!(
            lines,
            [
                ("void fib(void) {", None),
                ("if (!skip) {", Some(condition)),
                ("/* unmapped */", None),
                ("value = 1;", Some(work)),
                ("}", None),
                ("/* after guard */", None),
                ("return;", Some(after)),
                ("}", None),
            ]
        );
    }

    #[test]
    fn native_display_keeps_the_original_address_of_a_retargeted_jump() {
        use ast::Stmt;

        let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples/hello_x64.elf");
        let p = crate::analyze_file(file, &bunkai_core::LoadOptions::default()).unwrap();
        let f = p.functions.values().find(|f| f.name == "fib").unwrap();
        let base = f.blocks.iter().map(|b| b.start).min().unwrap();
        let mut insns = f.insns();
        let first_jump = insns.next().unwrap().addr;
        let intermediate_label = insns.next().unwrap().addr;
        let second_jump = insns.next().unwrap().addr;
        let final_label = insns.next().unwrap().addr;
        let loc = |addr| Stmt::Loc(u32::try_from(addr - base + 1).unwrap());
        let functions = [ast::Function {
            name: "fib".into(),
            ret: ast::Ty::Void,
            params: vec![],
            variadic: false,
            locals: vec![],
            slots: vec![],
            body: vec![
                loc(first_jump),
                Stmt::Goto("intermediate".into()),
                Stmt::Comment("gap".into()),
                loc(intermediate_label),
                Stmt::Label("intermediate".into()),
                loc(second_jump),
                Stmt::Goto("done".into()),
                Stmt::Comment("gap".into()),
                loc(final_label),
                Stmt::Label("done".into()),
                Stmt::Return(None),
            ],
            structs: vec![],
            reaches: Default::default(),
        }];
        let (original, original_addrs) = line_addrs(f, &functions, TypeStyle::Fixed);
        let expected: Vec<_> = original
            .lines()
            .zip(original_addrs)
            .filter_map(|(line, addr)| match line.trim() {
                "intermediate:" => None,
                "goto intermediate;" => Some(("    goto done;", addr)),
                _ => Some((line, addr)),
            })
            .collect();
        let (text, addrs) = native_line_addrs(f, &functions, TypeStyle::Fixed);
        assert!(expected.contains(&("    goto done;", Some(first_jump))));
        assert!(expected.contains(&("    goto done;", Some(second_jump))));
        assert!(expected.contains(&("done:", Some(final_label))));
        assert_eq!(text.lines().count(), addrs.len());
        assert_eq!(text.lines().zip(addrs).collect::<Vec<_>>(), expected);
        assert_eq!(line_addrs(f, &functions, TypeStyle::Fixed).0, original);
    }

    #[test]
    fn native_display_removes_jump_and_label_without_moving_instruction_addresses() {
        use ast::Stmt;

        let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples/hello_x64.elf");
        let p = crate::analyze_file(file, &bunkai_core::LoadOptions::default()).unwrap();
        let f = p.functions.values().find(|f| f.name == "fib").unwrap();
        let base = f.blocks.iter().map(|b| b.start).min().unwrap();
        let mut insns = f.insns();
        let before = insns.next().unwrap().addr;
        let jump = insns.next().unwrap().addr;
        let label = insns.next().unwrap().addr;
        let after = insns.next().unwrap().addr;
        let loc = |addr| Stmt::Loc(u32::try_from(addr - base + 1).unwrap());
        let functions = [ast::Function {
            name: "fib".into(),
            ret: ast::Ty::Void,
            params: vec![],
            variadic: false,
            locals: vec![],
            slots: vec![],
            body: vec![
                loc(before),
                Stmt::Comment("before".into()),
                loc(jump),
                Stmt::Goto("done".into()),
                loc(label),
                Stmt::Label("done".into()),
                Stmt::Comment("unmapped".into()),
                loc(after),
                Stmt::Return(None),
            ],
            structs: vec![],
            reaches: Default::default(),
        }];
        let (original, original_addrs) = line_addrs(f, &functions, TypeStyle::Fixed);
        let (text, addrs) = native_line_addrs(f, &functions, TypeStyle::Fixed);
        let (expected, removed): (Vec<_>, Vec<_>) = original
            .lines()
            .zip(original_addrs)
            .partition(|(line, _)| !matches!(line.trim(), "goto done;" | "done:"));
        assert_eq!(
            removed,
            vec![("    goto done;", Some(jump)), ("done:", Some(label))]
        );
        assert!(expected.contains(&("    /* unmapped */", None)));
        assert_eq!(text.lines().count(), addrs.len());
        assert_eq!(text.lines().zip(addrs).collect::<Vec<_>>(), expected);
        assert_eq!(line_addrs(f, &functions, TypeStyle::Fixed).0, original);
    }

    #[test]
    fn calls_are_found_by_the_name_they_are_printed_with() {
        let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples/hello_x64.elf");
        let mut p = crate::analyze_file(file, &bunkai_core::LoadOptions::default()).unwrap();
        let lang = bunkai_lang::by_id("c").unwrap();
        let mut fib = p.functions[&analysis(&p, lang).by_name["fib"]].clone();
        fib.name = "fib.constprop.0".into();
        let addr = fib.addr;
        p.add_function(fib);
        let targets = call_targets(&p, lang);
        assert_eq!(targets.get("fib_constprop_0"), Some(&Some(addr)));
    }

    #[test]
    fn a_callee_module_is_reused_with_locations_within_one_program() {
        if bunkai_llvm::opt::backend().is_none() {
            return;
        }
        let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples/hello_x64.elf");
        let load = || crate::analyze_file(file, &bunkai_core::LoadOptions::default()).unwrap();
        let mut p = load();
        let lang = bunkai_lang::by_id("c").unwrap();
        let shared = analysis(&p, lang);
        let main = &p.functions[&shared.by_name["main"]];
        let fib = &p.functions[&shared.by_name["fib"]];
        let main_module = shared.module(&p, main, lang).unwrap();
        assert_eq!(options(&p, &main_module, lang).arity.get("fib"), Some(&1));

        let slot = Arc::clone(&shared.modules.lock().unwrap()[&fib.addr]);
        let analyzed_callee = slot.lock().unwrap().clone().unwrap();
        let displayed_callee = shared.module(&p, fib, lang).unwrap();
        assert!(Arc::ptr_eq(&analyzed_callee, &displayed_callee));
        assert!(
            displayed_callee[0]
                .blocks
                .iter()
                .any(|b| b.term_loc.is_some())
        );

        assert!(!Arc::ptr_eq(&shared, &analysis(&load(), lang)));
        assert!(!Arc::ptr_eq(
            &shared,
            &analysis(&p, bunkai_lang::by_id("go").unwrap()),
        ));
        p.add_function(fib.clone());
        assert!(!Arc::ptr_eq(&shared, &analysis(&p, lang)));
    }
}

#[cfg(test)]
mod version_tests {
    use super::glibc_version;

    fn needs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_newest_glibc_release_is_the_lower_bound() {
        let v = needs(&[
            "GCC_3.0",
            "GLIBC_2.2.5",
            "GLIBC_2.34",
            "GLIBC_2.4",
            "GLIBC_PRIVATE",
        ]);
        // 2.34 is newer than 2.4 and 2.2.5 (numbers, not text)
        assert_eq!(glibc_version(&v), Some((2, 34, 0)));
        assert_eq!(glibc_version(&needs(&["GLIBC_2.2.5"])), Some((2, 2, 5)));
    }

    #[test]
    fn the_layouts_follow_the_c_library_and_the_architecture() {
        use super::{Layouts, layouts_for};
        use bunkai_core::{Arch, Format};
        let glibc = needs(&["libc.so.6"]);
        let v = needs(&["GLIBC_2.34"]);
        assert_eq!(
            layouts_for(Format::Elf, Arch::X86_64, &glibc, &v),
            Some(Layouts::new("glibc", "x86_64").with_version(Some((2, 34, 0))))
        );
        assert_eq!(
            layouts_for(Format::Elf, Arch::Arm64, &glibc, &[]),
            Some(Layouts::new("glibc", "arm64"))
        );
        let musl = needs(&["libc.musl-aarch64.so.1"]);
        assert_eq!(
            layouts_for(Format::Elf, Arch::Arm64, &musl, &[]),
            Some(Layouts::new("musl", "arm64"))
        );
        let system = needs(&["/usr/lib/libSystem.B.dylib"]);
        for (arch, name) in [(Arch::Arm64, "arm64"), (Arch::X86_64, "x86_64")] {
            assert_eq!(
                layouts_for(Format::MachO, arch, &system, &[]),
                Some(Layouts::new("darwin", name))
            );
        }
        assert_eq!(layouts_for(Format::MachO, Arch::Arm, &system, &[]), None);
        assert_eq!(layouts_for(Format::Elf, Arch::Arm64, &system, &[]), None);
        // no C library named (a static binary), another architecture, another format
        assert_eq!(layouts_for(Format::Elf, Arch::X86_64, &[], &v), None);
        assert_eq!(layouts_for(Format::Elf, Arch::Arm, &glibc, &v), None);
        assert_eq!(layouts_for(Format::MachO, Arch::Arm64, &glibc, &v), None);
    }

    #[test]
    fn versions_of_other_libraries_say_nothing() {
        assert_eq!(
            glibc_version(&needs(&["GCC_3.0", "CXXABI_1.3", "GLIBC_PRIVATE"])),
            None
        );
        assert_eq!(glibc_version(&[]), None);
        assert_eq!(glibc_version(&needs(&["GLIBC_2.x"])), None);
    }
}
