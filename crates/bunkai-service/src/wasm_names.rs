//! Give a WebAssembly function the names of its debug information.
//!
//! Names go to the parameters, to the Wasm locals that hold one variable for the whole function,
//! and to the parts of the stack frame that hold one scalar variable. The types stay the ones the
//! code was recovered with: changing a declaration would change what the expressions mean, so the
//! signature of the source is written as a comment.

// the DWARF tags are matched as the constants they are
#![allow(non_upper_case_globals)]

use bunkai_core::debuginfo::{
    DW_TAG_array_type, DW_TAG_base_type, DW_TAG_class_type, DW_TAG_const_type,
    DW_TAG_enumeration_type, DW_TAG_pointer_type, DW_TAG_reference_type, DW_TAG_restrict_type,
    DW_TAG_rvalue_reference_type, DW_TAG_structure_type, DW_TAG_typedef, DW_TAG_union_type,
    DW_TAG_volatile_type, DebugFunction, DebugType, ParamClass, WasmPlace,
};
use bunkai_core::{Function, Program};
use bunkai_decomp::ast::{self, Expr, Stmt, Ty};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};

type Types = BTreeMap<usize, DebugType>;

/// Names that C does not take for a variable.
const KEYWORDS: &[&str] = &[
    "auto", "bool", "break", "case", "char", "const", "continue", "default", "do", "double",
    "else", "enum", "extern", "false", "float", "for", "goto", "if", "inline", "int", "long",
    "register", "restrict", "return", "short", "signed", "sizeof", "static", "struct", "switch",
    "true", "typedef", "union", "unsigned", "void", "volatile", "while", "NULL",
];

pub(crate) fn apply<'a>(
    p: &Program,
    f: &Function,
    function: Cow<'a, ast::Function>,
) -> Cow<'a, ast::Function> {
    let Some(debug) = p.bin.debug.functions.get(&f.addr) else {
        return function;
    };
    let mut d = function.into_owned();
    bunkai_decomp::lay_out_frame(&mut d);
    let types = debug
        .type_table
        .and_then(|table| p.bin.debug.type_tables.get(table));
    rename(debug, types, &mut d);
    if let Some(signature) = types.and_then(|types| signature(debug, types)) {
        d.body.insert(0, Stmt::Comment(signature));
    }
    Cow::Owned(d)
}

/// What is renamed: variables, and members of the frame.
#[derive(Default)]
struct Names {
    variables: HashMap<String, String>,
    fields: HashMap<String, String>,
}

fn rename(debug: &DebugFunction, types: Option<&Types>, d: &mut ast::Function) {
    let mut taken = mentioned(d);
    let mut names = Names::default();
    let scalars: Vec<(&str, u64)> = debug
        .wasm_variables
        .iter()
        .filter_map(|v| match v.place {
            WasmPlace::Frame(at) if scalar(types, v.ty) => Some((v.name.as_str(), at)),
            _ => None,
        })
        .collect();
    // the parts of the frame that the code reads as variables or as fields
    let fields = field_names(d);
    for &(name, at) in &scalars {
        // blocks that do not live at the same time share their places
        if scalars.iter().any(|&(other, o)| o == at && other != name) {
            continue;
        }
        let piece = format!("frame_{at:x}");
        if d.locals.iter().any(|(n, _)| *n == piece) {
            if let Some(name) = free(name, &taken) {
                taken.insert(name.clone());
                names.variables.insert(piece, name);
            }
        } else {
            let field = format!("field_{at:x}");
            if fields.contains(&field)
                && let Some(name) = identifier(name)
                && !names.fields.values().any(|n| *n == name)
                && !is_generated(&name)
            {
                names.fields.insert(field, name);
            }
        }
    }
    // compilers reuse a local, a parameter's too, once its value is not needed
    let written = assigned(&d.body);
    for (local, name, param) in locals(debug, &d.params) {
        let old = format!("local_{local}");
        let whole = debug
            .wasm_variables
            .iter()
            .any(|v| !v.partial && !v.nested && v.place == WasmPlace::Local(local));
        if written.contains(&old) && !whole {
            continue;
        }
        // a parameter that is also copied into the frame keeps both apart
        let name = match free(name, &taken) {
            Some(name) if !name.ends_with('_') => Some(name),
            _ if param => free(&format!("{name}_arg"), &taken),
            _ => None,
        };
        if let Some(name) = name {
            taken.insert(name.clone());
            names.variables.insert(old, name);
        }
    }
    names.apply(d);
}

/// The Wasm locals that a variable of the source names: its index, the name, and whether it is
/// a parameter.
fn locals<'a>(debug: &'a DebugFunction, params: &[(String, Ty)]) -> Vec<(u32, &'a str, bool)> {
    let mut found = BTreeMap::new();
    let mut shared = HashSet::new();
    for v in debug.wasm_variables.iter().filter(|v| !v.nested) {
        if let WasmPlace::Local(k) = v.place
            && (v.param || k as usize >= params.len())
            && found
                .insert(k, (v.name.as_str(), v.param))
                .is_some_and(|(other, _)| other != v.name)
        {
            shared.insert(k);
        }
    }
    // Compilers of C keep one local for one parameter, unless a result or a wide value takes
    // more: then the numbers differ and nothing can be said.
    let matching = debug.params.len() == params.len()
        && debug
            .params
            .iter()
            .zip(params)
            .all(|(source, (_, ty))| match source.class {
                ParamClass::Int => matches!(ty, Ty::UInt(32 | 64)),
                ParamClass::Float => matches!(ty, Ty::Other(t) if t == "float" || t == "double"),
                ParamClass::Other => false,
            });
    if matching {
        for (k, source) in debug.params.iter().enumerate() {
            found
                .entry(k as u32)
                .or_insert((source.name.as_str(), true));
        }
    }
    found
        .into_iter()
        .filter(|(k, _)| !shared.contains(k))
        .map(|(k, (name, param))| (k, name, param))
        .collect()
}

fn identifier(name: &str) -> Option<String> {
    let name = bunkai_decomp::structure::ast_name(name);
    let first = name.chars().next()?;
    (!first.is_ascii_digit() && !KEYWORDS.contains(&name.as_str())).then_some(name)
}

/// A name that the decompiler gives, which a source name must not be taken for.
fn is_generated(name: &str) -> bool {
    ["local_", "global_", "field_", "frame_", "gap_"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// `name`, or `name_` when something else already has it.
fn free(name: &str, taken: &HashSet<String>) -> Option<String> {
    let mut name = identifier(name)?;
    if is_generated(&name) {
        return None;
    }
    while taken.contains(&name) {
        name.push('_');
    }
    Some(name)
}

/// Every name that the function uses for something.
fn mentioned(d: &ast::Function) -> HashSet<String> {
    let mut all: HashSet<String> = d
        .params
        .iter()
        .chain(&d.locals)
        .map(|(n, _)| n.clone())
        .collect();
    all.insert(d.name.clone());
    for s in &d.body {
        s.each_expr(&mut |e| {
            e.walk(&mut |x| {
                if let Expr::Var(n) | Expr::Name(n) | Expr::Global(n) = x {
                    all.insert(n.clone());
                }
            });
        });
    }
    all
}

fn assigned(body: &[Stmt]) -> HashSet<String> {
    let mut all = HashSet::new();
    for s in body {
        s.walk(&mut |s| {
            all.extend(s.defines().cloned());
        });
    }
    all
}

fn field_names(d: &ast::Function) -> HashSet<String> {
    let mut all = HashSet::new();
    for s in &d.body {
        s.each_expr(&mut |e| {
            e.walk(&mut |x| {
                if let Expr::Member(base, field) = x
                    && matches!(&**base, Expr::Var(v) if v == "frame")
                {
                    all.insert(field.clone());
                }
            });
        });
    }
    all
}

impl Names {
    fn apply(&self, d: &mut ast::Function) {
        for (name, _) in d.params.iter_mut().chain(&mut d.locals) {
            self.variable(name);
        }
        // the declaration of the frame is text
        if let Some((_, Ty::Other(text))) = d.locals.iter_mut().find(|(n, _)| n == "frame") {
            for (old, new) in &self.fields {
                for (before, after) in [(' ', ';'), ('*', ';'), (' ', '[')] {
                    *text = text.replace(
                        &format!("{before}{old}{after}"),
                        &format!("{before}{new}{after}"),
                    );
                }
            }
        }
        self.statements(&mut d.body);
    }

    fn variable(&self, name: &mut String) {
        if let Some(new) = self.variables.get(name) {
            name.clone_from(new);
        }
    }

    fn statements(&self, body: &mut [Stmt]) {
        for s in body {
            match s {
                Stmt::Assign(name, _) => self.variable(name),
                Stmt::Results(names, _) => names.iter_mut().for_each(|n| self.variable(n)),
                _ => {}
            }
            s.each_expr_shallow_mut(&mut |e| {
                e.walk_mut(&mut |x| match x {
                    Expr::Var(name) => self.variable(name),
                    Expr::Assign(name, _) => self.variable(name),
                    Expr::Member(base, field) if matches!(&**base, Expr::Var(v) if v == "frame") => {
                        if let Some(new) = self.fields.get(field) {
                            field.clone_from(new);
                        }
                    }
                    _ => {}
                });
            });
            for block in s.blocks_mut() {
                self.statements(block);
            }
        }
    }
}

/// Through `typedef`, `const` and the like.
fn resolved(types: &Types, mut id: Option<usize>) -> Option<&DebugType> {
    for _ in 0..16 {
        let ty = types.get(&id?)?;
        if !matches!(
            ty.tag,
            DW_TAG_typedef | DW_TAG_const_type | DW_TAG_volatile_type | DW_TAG_restrict_type
        ) {
            return Some(ty);
        }
        id = ty.target;
    }
    None
}

/// Whether a variable of this type is one value in memory, not parts of one.
fn scalar(types: Option<&Types>, id: Option<usize>) -> bool {
    types
        .and_then(|types| resolved(types, id))
        .is_some_and(|ty| {
            matches!(
                ty.tag,
                DW_TAG_base_type
                    | DW_TAG_enumeration_type
                    | DW_TAG_pointer_type
                    | DW_TAG_reference_type
                    | DW_TAG_rvalue_reference_type
            )
        })
}

/// A type as C writes it; `None` for what does not fit in a short form.
fn type_name(types: &Types, id: Option<usize>, depth: u32) -> Option<String> {
    // no type is `void`: what a `void *` points to
    let Some(id) = id else {
        return Some("void".into());
    };
    let ty = types.get(&id)?;
    if depth > 8 {
        return None;
    }
    let target = || type_name(types, ty.target, depth + 1);
    let tagged = |keyword: &str| Some(ty.name.clone().unwrap_or_else(|| keyword.into()));
    let pointer = |mark: &str| {
        let target = target()?;
        Some(declaration(&target, mark))
    };
    let qualified = |word: &str| {
        let target = target()?;
        Some(if target.ends_with(['*', '&']) {
            format!("{target} {word}")
        } else {
            format!("{word} {target}")
        })
    };
    match ty.tag {
        DW_TAG_pointer_type => pointer("*"),
        DW_TAG_reference_type => pointer("&"),
        DW_TAG_rvalue_reference_type => pointer("&&"),
        DW_TAG_const_type => qualified("const"),
        DW_TAG_volatile_type => qualified("volatile"),
        DW_TAG_restrict_type => target(),
        DW_TAG_structure_type => tagged("struct"),
        DW_TAG_class_type => tagged("class"),
        DW_TAG_union_type => tagged("union"),
        DW_TAG_enumeration_type => tagged("enum"),
        DW_TAG_array_type => Some(format!("{}[]", target()?)),
        DW_TAG_base_type | DW_TAG_typedef => ty.name.clone(),
        _ => None,
    }
}

/// `int dot(const Point *a, const Point *b)`, unless a type or a name cannot be written.
fn signature(debug: &DebugFunction, types: &Types) -> Option<String> {
    let mut params = Vec::new();
    for param in &debug.params {
        let ty = type_name(types, param.ty, 0)?;
        params.push(declaration(&ty, &param.name));
    }
    let result = match debug.return_type {
        None => "void".into(),
        ty => type_name(types, ty, 0)?,
    };
    let text = format!(
        "{}({})",
        declaration(&result, &debug.name),
        params.join(", ")
    );
    (!text.contains("*/") && !text.chars().any(char::is_control)).then_some(text)
}

fn declaration(ty: &str, name: &str) -> String {
    let gap = if ty.ends_with(['*', '&']) || name.is_empty() {
        ""
    } else {
        " "
    };
    format!("{ty}{gap}{name}")
}
