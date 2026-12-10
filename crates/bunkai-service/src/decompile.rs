//! Decompilation of one function: lift → LLVM → structure (the glue shared by the CLI and the UI).

use bunkai_core::{Function, Program};
use bunkai_decomp::{DataModel, Options, TypeStyle, ast, ir};
use bunkai_lang::Lang;

/// Options for the structurer: string literals by global name, argument counts of callees.
pub fn options(p: &Program, module: &[ir::Func], lang: &dyn Lang) -> Options {
    let mut o = Options {
        model: Some(model_for(p)),
        ..Options::default()
    };
    for s in &p.strings {
        let n = match p.labels.get(&s.addr) {
            Some(l) => bunkai_llvm::ident(l),
            None => format!("g_{:x}", s.addr),
        };
        o.strings.insert(n, s.value.clone());
        o.string_addrs.insert(s.addr, s.value.clone());
    }
    for callee in module.iter().flat_map(|m| m.callees()) {
        if let Some(g) = p
            .functions
            .values()
            .find(|g| g.thunk_of.is_none() && bunkai_llvm::ident(&g.name) == callee)
            && let Ok(t) = optimized(p, g, false, lang)
            && let Ok(ms) = ir::parse_module(&t)
            && let Some(m) = ms.iter().find(|m| m.name == callee)
        {
            o.arity.insert(callee.clone(), bunkai_decomp::arity(m));
        }
    }
    o
}

/// The function's IR after LLVM's simplification (`locs`: keep the machine addresses as debug locations).
pub fn optimized(p: &Program, f: &Function, locs: bool, lang: &dyn Lang) -> Result<String, String> {
    let l = bunkai_llvm::lift_abi(p, f, locs, &lang.abi(p))?;
    bunkai_llvm::optimize(&l.ir)
}

/// Decompile the function into AST form (statements carry `Stmt::Loc` markers, see [`line_addrs`]).
pub fn decompile(p: &Program, f: &Function, lang: &dyn Lang) -> Result<Vec<ast::Function>, String> {
    let text = optimized(p, f, true, lang)?;
    let module = ir::parse_module(&text)?;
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
        lang.rewrite(d);
    }
    fs
}

/// C identifier of a symbol as the decompiler first prints it -> the one its language reads as.
pub fn demangled(p: &Program, lang: &dyn Lang) -> std::collections::HashMap<String, String> {
    let mut m = std::collections::HashMap::new();
    for l in p.labels.values() {
        if let Some(d) = lang.demangle(l) {
            m.insert(c_ident(l), c_ident(&d));
        }
    }
    m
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
