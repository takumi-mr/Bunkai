//! Decompilation of one function: lift → LLVM → structure (the glue shared by the CLI and the UI).

use bunkai_core::{Function, Program};
use bunkai_decomp::{DataModel, Options, TypeStyle, ast, ir, structs};
use bunkai_lang::Lang;
use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

type ParsedModule = Arc<[ir::Func]>;
type ModuleSlot = Arc<Mutex<Option<ParsedModule>>>;

/// Per-language facts and lazily analyzed functions, owned by one Program.
struct Analysis {
    by_name: HashMap<String, u64>,
    caps: HashMap<u64, usize>,
    modules: Mutex<HashMap<u64, ModuleSlot>>,
    arities: Mutex<HashMap<String, usize>>,
    /// the structures of the whole program (`None`: too large to look at as one)
    structs: OnceLock<Option<Arc<structs::Table>>>,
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
            structs: OnceLock::new(),
        })
}

impl Analysis {
    /// The same module serves the structurer and arity inference. Keep locations
    /// so that a function first seen as a callee can still be displayed later.
    fn module(&self, p: &Program, f: &Function, lang: &dyn Lang) -> Result<ParsedModule, String> {
        let parse = || ir::parse_module(&optimized(p, f, true, lang)?).map(ParsedModule::from);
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

/// Options for the structurer: string literals by global name, argument counts of callees.
pub fn options(p: &Program, module: &[ir::Func], lang: &dyn Lang) -> Options {
    let analysis = analysis(p, lang);
    let mut o = Options {
        model: Some(model_for(p)),
        ..Options::default()
    };
    for s in p.strings.iter().filter(|_| lang.c_strings()) {
        let n = match p.labels.get(&s.addr) {
            Some(l) => bunkai_llvm::ident(l),
            None => format!("g_{:x}", s.addr),
        };
        o.strings.insert(n, s.value.clone());
        o.string_addrs.insert(s.addr, s.value.clone());
    }
    o.ignore_indirect_args = lang.ignore_indirect_args();
    let mut ar = Arities {
        p,
        lang,
        analysis: &analysis,
        memo: HashMap::new(),
        model: model_for(p),
    };
    if let [m] = module
        && let Some(addr) = analysis.by_name.get(&m.name)
    {
        o.max_params = analysis.caps.get(addr).copied();
    }
    for callee in module.iter().flat_map(|m| m.callees()) {
        if let Some(n) = ar.of(&callee, ARITY_DEPTH) {
            o.arity.insert(callee.clone(), n);
        }
    }
    analysis
        .arities
        .lock()
        .unwrap()
        .extend(ar.memo.into_iter().filter_map(|(name, n)| Some((name, n?))));
    o
}

/// The function's IR after LLVM's simplification (`locs`: keep the machine addresses as debug locations).
pub fn optimized(p: &Program, f: &Function, locs: bool, lang: &dyn Lang) -> Result<String, String> {
    let l = bunkai_llvm::lift_abi(p, f, locs, &lang.abi(p))?;
    bunkai_llvm::optimize(&l.ir)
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
    // first, so that argument counts are worked out in the same order every time
    let shared = program_structs(p, lang);
    let mut fs = plain(p, f, lang)?;
    let model = model_for(p);
    let table = shared.unwrap_or_else(|| {
        let facts: Vec<_> = fs
            .iter()
            .take(1)
            .map(|d| (f.addr, structs::facts(d, model.pointer)))
            .collect();
        Arc::new(structs::solve(&facts, &|_| None, model.pointer))
    });
    for d in fs.iter_mut().take(1) {
        table.apply(d, f.addr, edits, &model);
    }
    Ok((fs, table))
}

/// Everything but the structures, which are decided from this form.
fn plain(p: &Program, f: &Function, lang: &dyn Lang) -> Result<Vec<ast::Function>, String> {
    let module = analysis(p, lang).module(p, f, lang)?;
    let o = options(p, &module, lang);
    Ok(finish(
        p,
        lang,
        module
            .iter()
            .map(|m| bunkai_decomp::decompile_func(m, &o))
            .collect(),
    ))
}

/// Structures are shared between functions in programs of at most this many; beyond,
/// each function has its own, since all of them have to be decompiled to share them.
const SHARE_LIMIT: usize = 4000;

/// The structures of the program, worked out once from all of its functions.
fn program_structs(p: &Program, lang: &dyn Lang) -> Option<Arc<structs::Table>> {
    let analysis = analysis(p, lang);
    let table = analysis.structs.get_or_init(|| {
        let functions: Vec<&Function> = p
            .functions
            .values()
            .filter(|g| g.thunk_of.is_none())
            .collect();
        if functions.len() > SHARE_LIMIT {
            return None;
        }
        // LLVM takes most of the time and each function is independent: all cores
        let next = AtomicUsize::new(0);
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
        std::thread::scope(|s| {
            for _ in 0..threads.min(functions.len()) {
                s.spawn(|| {
                    while let Some(f) = functions.get(next.fetch_add(1, Ordering::Relaxed)) {
                        let _ = catch_unwind(AssertUnwindSafe(|| analysis.module(p, f, lang)));
                    }
                });
            }
        });
        let pointer = model_for(p).pointer;
        let facts: Vec<(u64, structs::Facts)> = functions
            .iter()
            .filter_map(|f| {
                let fs = catch_unwind(AssertUnwindSafe(|| plain(p, f, lang))).ok()?;
                Some((f.addr, structs::facts(fs.ok()?.first()?, pointer)))
            })
            .collect();
        let targets = call_targets(p, lang);
        Some(Arc::new(structs::solve(
            &facts,
            &|name| targets.get(name).copied().flatten(),
            pointer,
        )))
    });
    table.clone()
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
    p.bin.info.arch == bunkai_core::Arch::Jvm
}

/// Decompile and print: pseudo-C in `style`, or Java for bytecode. `renamed` gives
/// the user's names, which only the Java output needs here (the UI maps those of C),
/// and `edits` what the user said about structures.
pub fn render(
    p: &Program,
    f: &Function,
    lang: &dyn Lang,
    style: TypeStyle,
    renamed: &dyn Fn(u64) -> Option<String>,
    edits: &[structs::Edit],
) -> Result<Rendered, String> {
    if is_java(p) {
        let method = bunkai_java::decompile(p, f, renamed)?;
        let (text, lines) = bunkai_java::print(&method);
        return Ok(Rendered {
            structs: Arc::default(),
            functions: vec![method.function],
            text,
            lines: lines
                .into_iter()
                .map(|l| l.map(|l| f.addr + u64::from(l) - 1))
                .collect(),
        });
    }
    let (functions, structs) = with_structs(p, f, lang, edits)?;
    let (text, lines) = line_addrs(f, &functions, style);
    Ok(Rendered {
        structs,
        functions,
        text,
        lines,
    })
}

/// What a language adds to the structured output: readable symbol names, then its idioms.
pub fn finish(p: &Program, lang: &dyn Lang, mut fs: Vec<ast::Function>) -> Vec<ast::Function> {
    let names = demangled(p, lang);
    for d in &mut fs {
        if let Some(n) = names.get(&d.name) {
            d.name = n.clone();
        }
        if !names.is_empty() {
            for st in &mut d.body {
                st.each_expr_mut(&mut |e| {
                    e.walk_mut(&mut |x| {
                        if let ast::Expr::Global(g) = x
                            && let Some(n) = names.get(g)
                        {
                            *g = n.clone();
                        }
                    })
                });
            }
        }
        lang.rewrite(p, d);
    }
    fs
}

/// C identifier of a symbol as the decompiler first prints it -> the one its language reads as.
pub fn demangled(p: &Program, lang: &dyn Lang) -> std::collections::HashMap<String, String> {
    let mut m = std::collections::HashMap::new();
    for l in p.labels.values() {
        if let Some(d) = lang.demangle(l) {
            m.insert(c_ident(l), display_ident(lang, &d));
        }
    }
    m
}

pub fn display_ident(lang: &dyn Lang, name: &str) -> String {
    if lang.qualified_symbols() {
        name.split("::").map(c_ident).collect::<Vec<_>>().join("::")
    } else {
        c_ident(name)
    }
}

/// Identifier as the C output prints it.
pub fn c_ident(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// The C data model a binary was most likely compiled for, from its format and architecture.
/// 64-bit Windows is LLP64 (`long` stays 32 bits), other 64-bit targets LP64, the rest ILP32;
/// plain `char` is unsigned on ARM (except Apple and Windows), PowerPC and RISC-V.
pub fn model_for(p: &Program) -> DataModel {
    use bunkai_core::{Arch, Format};
    let i = &p.bin.info;
    let windows = i.format == Format::Pe;
    let m = match (i.arch.bits(), windows) {
        (64, true) => DataModel::LLP64,
        (64, false) => DataModel::LP64,
        (_, true) => DataModel {
            wchar: 2,
            ..DataModel::ILP32
        },
        _ => DataModel::ILP32,
    };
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

fn line_addrs_now(f: &Function, fs: &[ast::Function]) -> (String, Vec<Option<u64>>) {
    let base = f.blocks.iter().map(|b| b.start).min().unwrap_or(f.addr);
    let (mut text, mut map) = (String::new(), vec![]);
    for (k, d) in fs.iter().enumerate() {
        if k > 0 {
            text.push('\n');
            map.push(None);
        }
        let (t, m) = d.to_c_mapped();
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
struct Arities<'a> {
    p: &'a Program,
    lang: &'a dyn Lang,
    analysis: &'a Analysis,
    /// `None` while being worked out (recursion) or when it could not be
    memo: HashMap<String, Option<usize>>,
    model: DataModel,
}

impl Arities<'_> {
    fn of(&mut self, name: &str, depth: u32) -> Option<usize> {
        if let Some(v) = self.memo.get(name) {
            return *v;
        }
        if let Some(n) = self.analysis.arities.lock().unwrap().get(name).copied() {
            return Some(n);
        }
        let Some(g) = self
            .analysis
            .by_name
            .get(name)
            .and_then(|addr| self.p.functions.get(addr))
        else {
            // not part of the binary: a library function we know the prototype of
            return bunkai_decomp::proto::lookup(name, &self.model).map(|p| p.params.len());
        };
        if depth == 0 {
            return None;
        }
        self.memo.insert(name.to_string(), None);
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
                    ignore_indirect_args: self.lang.ignore_indirect_args(),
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
        self.memo.insert(name.to_string(), r);
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
