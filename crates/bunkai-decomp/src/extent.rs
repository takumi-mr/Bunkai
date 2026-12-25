//! How far a function reaches from an address it is given.
//!
//! ```text
//! int number(char *text, long *out) { ... *out = n; ... }
//! number(argv[1], (long *)((char *)frame + 0x30));
//! ```
//!
//! `number` only touches 8 bytes at `out`, whatever it calls. So the caller can keep the piece of
//! its stack frame at 0x30 in a variable of its own ([`crate::stack::split`]): nobody goes from
//! there to its neighbors. An address that is kept, returned, computed with or handed to an
//! unknown function may reach anything.

use crate::ast::{BinOp, Expr, Function, Stmt, Ty, UnOp};
use crate::datamodel::DataModel;
use crate::stack::each_child;
use crate::{proto, structs};
use std::collections::{HashMap, HashSet};

/// How many bytes from each argument on a function may read or write. `None`: any number, as for
/// an argument that is not listed.
pub type Ends = Vec<Option<u64>>;

/// Callee -> how far it goes.
pub type Reaches = HashMap<String, Ends>;

/// Beyond this a function that calls itself with `p + 8` never ends.
const FARTHEST: u64 = 1 << 16;

/// What one function does with the addresses in its parameters.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    /// where its own accesses end, by parameter
    ends: Ends,
    passes: Vec<Pass>,
}

/// `callee(.., parameter + offset, ..)`
#[derive(Debug, Clone)]
struct Pass {
    parameter: usize,
    callee: String,
    argument: usize,
    offset: u64,
    /// what the catalog says, for a function of a library
    library: Option<u64>,
}

struct Walk<'a> {
    model: &'a DataModel,
    /// variables that always hold a parameter's address, and how far from it
    fixed: HashMap<String, (usize, i128)>,
    out: Facts,
}

impl Walk<'_> {
    /// The parameter that `e` is an address from, and the offset.
    fn place(&self, e: &Expr) -> Option<(usize, i128)> {
        match e {
            Expr::Var(v) => self.fixed.get(v).copied(),
            Expr::PtrAdd(p, k) | Expr::Bin(BinOp::Add, p, k) => {
                let Expr::Int(k) = **k else { return None };
                let (p, at) = self.place(p)?;
                Some((p, at + k))
            }
            Expr::Bin(BinOp::Sub, p, k) => {
                let Expr::Int(k) = **k else { return None };
                let (p, at) = self.place(p)?;
                Some((p, at - k))
            }
            Expr::Cast {
                e,
                ty: Ty::Ptr | Ty::Other(_) | Ty::Int(64) | Ty::UInt(64),
                ..
            } => self.place(e),
            _ => None,
        }
    }

    fn unknown(&mut self, parameter: usize) {
        self.out.ends[parameter] = None;
    }

    fn access(&mut self, (parameter, at): (usize, i128), ty: &Ty) {
        let bits = if *ty == Ty::Ptr {
            self.model.pointer
        } else {
            ty.bits()
        };
        let end = &mut self.out.ends[parameter];
        *end = match (*end, u64::try_from(at)) {
            (Some(end), Ok(at)) => Some(end.max(at + u64::from(bits.div_ceil(8)))),
            _ => None,
        };
    }

    /// `alone`: nothing is done with the value.
    fn expr(&mut self, e: &Expr, alone: bool) {
        if let Some((parameter, _)) = self.place(e) {
            self.unknown(parameter);
            return;
        }
        match e {
            Expr::Deref { ty, ptr, .. } => match self.place(ptr) {
                Some(at) => self.access(at, ty),
                None => self.expr(ptr, false),
            },
            // whether it is null, or before another
            Expr::Bin(
                BinOp::Eq
                | BinOp::Ne
                | BinOp::SLt
                | BinOp::SLe
                | BinOp::SGt
                | BinOp::SGe
                | BinOp::ULt
                | BinOp::ULe
                | BinOp::UGt
                | BinOp::UGe,
                a,
                b,
            ) => {
                for x in [a, b] {
                    if self.place(x).is_none() {
                        self.expr(x, false);
                    }
                }
            }
            Expr::Un(UnOp::LNot, x) if self.place(x).is_some() => {}
            Expr::Call { callee, args } => {
                let Expr::Global(name) = &**callee else {
                    self.expr(callee, false);
                    args.iter().for_each(|a| self.expr(a, false));
                    return;
                };
                for (argument, a) in args.iter().enumerate() {
                    let Some((parameter, at)) = self.place(a) else {
                        self.expr(a, false);
                        continue;
                    };
                    let Ok(offset) = u64::try_from(at) else {
                        self.unknown(parameter);
                        continue;
                    };
                    self.out.passes.push(Pass {
                        parameter,
                        callee: name.clone(),
                        argument,
                        offset,
                        library: library(name, args, argument, alone, self.model),
                    });
                }
            }
            e => each_child(e, &mut |x| self.expr(x, false)),
        }
    }

    fn condition(&mut self, e: &Expr) {
        if self.place(e).is_none() {
            self.expr(e, false);
        }
    }

    fn stmts(&mut self, body: &[Stmt]) {
        for s in body {
            match s {
                Stmt::Store { ty, ptr, val } => {
                    match self.place(ptr) {
                        Some(at) => self.access(at, ty),
                        None => self.expr(ptr, false),
                    }
                    self.expr(val, false);
                }
                // another name for it
                Stmt::Assign(v, _) if self.fixed.contains_key(v) => {}
                Stmt::Expr(e) => self.expr(e, true),
                Stmt::If { cond, .. } | Stmt::While { cond, .. } | Stmt::DoWhile { cond, .. } => {
                    self.condition(cond);
                }
                s => s.each_expr_shallow(&mut |e| self.expr(e, false)),
            }
            // (there is no view of the blocks that does not change them)
            let mut nested = s.clone();
            for b in nested.blocks_mut() {
                self.stmts(b);
            }
        }
    }
}

/// What `f` does with the addresses it is given.
pub fn facts(f: &Function, model: &DataModel) -> Facts {
    let mut set: HashMap<&String, Vec<Option<&Expr>>> = HashMap::new();
    let mut all = vec![];
    for s in &f.body {
        s.walk(&mut |x| all.push(x.clone()));
    }
    for s in &all {
        for v in s.defines() {
            set.entry(v).or_default().push(match s {
                Stmt::Assign(_, e) => Some(e),
                _ => None,
            });
        }
    }
    let mut walk = Walk {
        model,
        fixed: HashMap::new(),
        out: Facts {
            ends: vec![Some(0); f.params.len()],
            passes: vec![],
        },
    };
    for (i, (v, _)) in f.params.iter().enumerate() {
        if set.contains_key(v) {
            walk.unknown(i);
        } else {
            walk.fixed.insert(v.clone(), (i, 0));
        }
    }
    loop {
        let more: Vec<(String, (usize, i128))> = set
            .iter()
            .filter(|(v, _)| !walk.fixed.contains_key(**v))
            .filter_map(|(v, es)| {
                let at = walk.place(es[0]?)?;
                let same = es.iter().all(|e| e.and_then(|e| walk.place(e)) == Some(at));
                same.then(|| ((*v).clone(), at))
            })
            .collect();
        if more.is_empty() {
            break;
        }
        walk.fixed.extend(more);
    }
    walk.stmts(&f.body);
    walk.out
}

/// How far each function of `functions` (address, facts) reaches from its parameters.
/// `resolve` gives the address of the function a call names. One that is `exported` does what the
/// catalog says of the function with its name, where its code does not show it.
pub fn solve(
    functions: &HashMap<u64, Facts>,
    resolve: &dyn Fn(&str) -> Option<u64>,
    exported: &dyn Fn(&str) -> bool,
) -> HashMap<u64, Ends> {
    let mut ends: HashMap<u64, Ends> = functions
        .iter()
        .map(|(a, f)| (*a, f.ends.clone()))
        .collect();
    let calls: HashMap<u64, Vec<Option<u64>>> = functions
        .iter()
        .map(|(a, f)| (*a, f.passes.iter().map(|p| resolve(&p.callee)).collect()))
        .collect();
    let exported: HashSet<&String> = functions
        .values()
        .flat_map(|f| &f.passes)
        .filter(|p| p.library.is_some() && exported(&p.callee))
        .map(|p| &p.callee)
        .collect();
    loop {
        let mut changed = false;
        for (addr, f) in functions {
            for (p, callee) in f.passes.iter().zip(&calls[addr]) {
                let Some(own) = ends[addr][p.parameter] else {
                    continue;
                };
                let reach = match callee {
                    Some(c) => ends
                        .get(c)
                        .and_then(|e| e.get(p.argument).copied().flatten())
                        .or(p.library.filter(|_| exported.contains(&p.callee))),
                    None => p.library,
                };
                // nothing at all of it is no place in it either
                let end = reach.map(|n| if n == 0 { 0 } else { p.offset + n });
                let new = end.map(|e| e.max(own)).filter(|e| *e <= FARTHEST);
                if new != Some(own) {
                    changed = true;
                    if let Some(e) = ends.get_mut(addr) {
                        e[p.parameter] = new;
                    }
                }
            }
        }
        if !changed {
            return ends;
        }
    }
}

/// The reach of what `f` calls: `own` of a function of the program (`None`: it is not one),
/// the catalog's of a library's.
pub fn of_calls(
    f: &Function,
    own: &dyn Fn(&str) -> Option<Ends>,
    exported: &dyn Fn(&str) -> bool,
    model: &DataModel,
) -> Reaches {
    let mut out = Reaches::new();
    let mut call = |e: &Expr, alone: bool| {
        let Expr::Call { callee, args } = e else {
            return;
        };
        let Expr::Global(name) = &**callee else {
            return;
        };
        let here: Ends = match own(name) {
            Some(ends) => (0..args.len())
                .map(|i| {
                    let known = || library(name, args, i, alone, model);
                    let own = ends.get(i).copied().flatten();
                    own.or_else(|| known().filter(|_| exported(name)))
                })
                .collect(),
            None => (0..args.len())
                .map(|i| library(name, args, i, alone, model))
                .collect(),
        };
        match out.get_mut(name) {
            None => {
                out.insert(name.clone(), here);
            }
            Some(old) => {
                old.truncate(here.len());
                for (old, new) in old.iter_mut().zip(here) {
                    *old = old.zip(new).map(|(a, b)| a.max(b));
                }
            }
        }
    };
    for s in &f.body {
        s.walk(&mut |s| {
            let first = match s {
                Stmt::Expr(e) => Some(std::ptr::from_ref(e)),
                _ => None,
            };
            s.each_expr_shallow(&mut |e| {
                e.walk(&mut |x| call(x, first == Some(std::ptr::from_ref(x))));
            });
        });
    }
    out
}

/// Functions that are told how much they read or write: the argument, and those whose product is
/// the size.
const SIZED: &[(&str, usize, &[usize])] = &[
    ("memset", 0, &[2]),
    ("memcpy", 0, &[2]),
    ("memcpy", 1, &[2]),
    ("memmove", 0, &[2]),
    ("memmove", 1, &[2]),
    ("mempcpy", 0, &[2]),
    ("mempcpy", 1, &[2]),
    ("memcmp", 0, &[2]),
    ("memcmp", 1, &[2]),
    ("bcmp", 0, &[2]),
    ("bcmp", 1, &[2]),
    ("bzero", 0, &[1]),
    ("explicit_bzero", 0, &[1]),
    ("read", 1, &[2]),
    ("write", 1, &[2]),
    ("pread", 1, &[2]),
    ("pread64", 1, &[2]),
    ("pwrite", 1, &[2]),
    ("pwrite64", 1, &[2]),
    ("recv", 1, &[2]),
    ("send", 1, &[2]),
    ("recvfrom", 1, &[2]),
    ("sendto", 1, &[2]),
    ("fread", 0, &[1, 2]),
    ("fwrite", 0, &[1, 2]),
    ("fgets", 0, &[1]),
    ("snprintf", 0, &[1]),
    ("vsnprintf", 0, &[1]),
    ("strftime", 0, &[1]),
    ("strncpy", 0, &[2]),
    ("strncpy", 1, &[2]),
    ("getcwd", 0, &[1]),
    ("readlink", 1, &[2]),
    ("readlinkat", 2, &[3]),
    ("gethostname", 0, &[1]),
    ("getrandom", 0, &[1]),
    ("ttyname_r", 1, &[2]),
    ("setsockopt", 3, &[4]),
    ("__memset_chk", 0, &[2]),
    ("__memcpy_chk", 0, &[2]),
    ("__memcpy_chk", 1, &[2]),
    ("__memmove_chk", 0, &[2]),
    ("__memmove_chk", 1, &[2]),
    ("__mempcpy_chk", 0, &[2]),
    ("__mempcpy_chk", 1, &[2]),
    // these are told how large the whole of it is
    ("__strcpy_chk", 0, &[2]),
    ("__stpcpy_chk", 0, &[2]),
    ("__strcat_chk", 0, &[2]),
    ("__strncpy_chk", 0, &[3]),
    ("__strncat_chk", 0, &[3]),
    ("__sprintf_chk", 0, &[2]),
    ("__vsprintf_chk", 0, &[2]),
    ("__snprintf_chk", 0, &[1]),
    ("__vsnprintf_chk", 0, &[1]),
    ("__fgets_chk", 0, &[1]),
    ("__read_chk", 1, &[3]),
    ("__getcwd_chk", 0, &[2]),
    ("__fread_chk", 0, &[2, 3]),
];

/// What is behind a `void *`, or behind a pointer to the first of a few: (function, argument,
/// bytes).
const FIXED: &[(&str, usize, u64)] = &[
    ("pipe", 0, 8),
    ("pipe2", 0, 8),
    ("socketpair", 3, 8),
    ("mbrtowc", 0, 4),
    ("mbtowc", 0, 4),
];

/// The same with glibc and musl on Linux: the state of a conversion, a set of signals, the
/// longest character.
const FIXED_ON_LINUX: &[(&str, usize, u64)] = &[
    ("mbrtowc", 3, 8),
    ("mbrlen", 2, 8),
    ("mbsinit", 0, 8),
    ("wcrtomb", 0, 16),
    ("wcrtomb", 2, 8),
    ("mbsrtowcs", 1, 8),
    ("mbsrtowcs", 3, 8),
    ("mbsnrtowcs", 1, 8),
    ("mbsnrtowcs", 4, 8),
    ("wcsrtombs", 1, 8),
    ("wcsrtombs", 3, 8),
    ("sigemptyset", 0, 128),
    ("sigfillset", 0, 128),
    ("sigaddset", 0, 128),
    ("sigdelset", 0, 128),
    ("sigismember", 0, 128),
    ("sigsuspend", 0, 128),
    ("sigpending", 0, 128),
    ("sigprocmask", 1, 128),
    ("sigprocmask", 2, 128),
    ("pthread_sigmask", 1, 128),
    ("pthread_sigmask", 2, 128),
];

/// What `ioctl` reads or writes, by its request: the size of a window, a group of processes, the
/// bytes that wait.
const REQUESTS: &[(u64, u64)] = &[
    (0x5413, 8),
    (0x5414, 8),
    (0x540f, 4),
    (0x5410, 4),
    (0x541b, 4),
];

/// Those that return the address they are given.
const GIVES_BACK: &[&str] = &[
    "memset",
    "memcpy",
    "memmove",
    "mempcpy",
    "fgets",
    "strncpy",
    "getcwd",
    "__memset_chk",
    "__memcpy_chk",
    "__memmove_chk",
    "__mempcpy_chk",
    "__strcpy_chk",
    "__stpcpy_chk",
    "__strcat_chk",
    "__strncpy_chk",
    "__strncat_chk",
    "__fgets_chk",
    "__getcwd_chk",
];

/// Functions whose pointer to a number is one to several of them.
const ARRAYS: &[&str] = &[
    "getgroups",
    "setgroups",
    "getgrouplist",
    "getloadavg",
    "erand48",
    "nrand48",
    "jrand48",
    "seed48",
    "lcong48",
    "backtrace",
    "backtrace_symbols",
    "backtrace_symbols_fd",
    "qsort",
    "utimes",
];

/// Functions that write one address through a `char **`.
const ONE_TEXT: &[&str] = &[
    "strtol",
    "strtoul",
    "strtoll",
    "strtoull",
    "strtoimax",
    "strtoumax",
    "strtod",
    "strtof",
    "strtold",
    "strtoq",
    "strtouq",
    "strsep",
    "getline",
    "getdelim",
    "asprintf",
    "vasprintf",
    "strtok_r",
    "__isoc23_strtol",
    "__isoc23_strtoul",
    "__isoc23_strtoll",
    "__isoc23_strtoull",
    "__isoc23_strtoimax",
    "__isoc23_strtoumax",
    "__asprintf_chk",
    "__vasprintf_chk",
];

/// How far a function of a library reaches from argument `i`, where the catalog says so.
fn library(name: &str, args: &[Expr], i: usize, alone: bool, model: &DataModel) -> Option<u64> {
    let number = |e: &Expr| {
        let mut e = e;
        while let Expr::Cast { e: x, .. } = e {
            e = x;
        }
        match e {
            Expr::Int(n) => u64::try_from(*n).ok(),
            _ => None,
        }
    };
    if let Some((.., sizes)) = SIZED.iter().find(|(n, a, _)| *n == name && *a == i) {
        if !alone && GIVES_BACK.contains(&name) {
            return None;
        }
        let mut size = 1u64;
        for s in *sizes {
            size = size.checked_mul(number(args.get(*s)?)?)?;
        }
        return Some(size).filter(|n| *n <= FARTHEST);
    }
    let linux = model.layouts.is_some_and(|l| l.library != "darwin");
    let fixed = |of: &[(&str, usize, u64)]| {
        let found = of.iter().find(|(n, a, _)| *n == name && *a == i);
        found.map(|(.., bytes)| *bytes)
    };
    if let Some(bytes) = fixed(FIXED).or_else(|| fixed(FIXED_ON_LINUX).filter(|_| linux)) {
        return Some(bytes);
    }
    if linux && (name, i) == ("ioctl", 2) {
        let request = number(args.get(1)?)?;
        let known = REQUESTS.iter().find(|(r, _)| *r == request);
        return known.map(|(_, bytes)| *bytes);
    }
    if let Some(size) = structs::library_size(name, args, i, model) {
        return Some(size);
    }
    let known = proto::lookup(name, model)?;
    let Ty::Other(t) = known.params.get(i)? else {
        return None;
    };
    let to = t.strip_suffix('*')?.trim_end();
    let to = to.strip_prefix("const ").unwrap_or(to);
    let size = match to {
        _ if ARRAYS.contains(&name) => return None,
        "char *" | "char*" => {
            return ONE_TEXT
                .contains(&name)
                .then_some(u64::from(model.pointer / 8));
        }
        "time_t" | "off_t" | "clock_t" => 8,
        "size_t" | "ssize_t" => model.pointer / 8,
        "int" | "unsigned" | "unsigned int" => model.int / 8,
        "long" | "unsigned long" => model.long / 8,
        "long long" | "unsigned long long" | "double" => 8,
        "float" => 4,
        _ => return None,
    };
    Some(u64::from(size))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Options, decompile};

    fn solved(ir: &str) -> HashMap<u64, Vec<Option<u64>>> {
        let fs = decompile(ir, &Options::default()).unwrap();
        let facts = fs
            .iter()
            .enumerate()
            .map(|(i, f)| (i as u64, facts(f, &DataModel::LP64)))
            .collect();
        let at = |name: &str| fs.iter().position(|f| f.name == name).map(|i| i as u64);
        solve(&facts, &at, &|_| false)
    }

    #[test]
    fn a_function_reaches_what_it_and_its_callees_touch() {
        let ends = solved(
            r#"
define void @leaf(i64 %rdi) {
  %a = add i64 %rdi, 4
  %p = inttoptr i64 %a to ptr
  store i32 1, ptr %p
  ret void
}
define void @outer(i64 %rdi, i64 %rsi) {
  %p = inttoptr i64 %rsi to ptr
  %n = icmp eq i64 %rdi, 0
  br i1 %n, label %out, label %in
in:
  %a = add i64 %rdi, 16
  call void @leaf(i64 %a)
  store i64 0, ptr %p
  br label %out
out:
  ret void
}
define void @kept(i64 %rdi, i64 %rsi) {
  %p = inttoptr i64 %rsi to ptr
  store i64 %rdi, ptr %p
  %q = call i64 @time(i64 %rsi)
  ret void
}
define void @unknown(i64 %rdi, i64 %rsi) {
  %x = call i64 @somewhere(i64 %rdi)
  %a = add i64 %rsi, %x
  %p = inttoptr i64 %a to ptr
  store i8 0, ptr %p
  ret void
}
"#,
        );
        assert_eq!(ends[&0], [Some(8)]);
        assert_eq!(ends[&1], [Some(24), Some(8)]);
        assert_eq!(ends[&2], [None, Some(8)]);
        assert_eq!(ends[&3], [None, None]);
    }

    #[test]
    fn a_function_that_goes_on_in_itself_reaches_anything() {
        let ends = solved(
            r#"
define void @walk(i64 %rdi, i64 %rsi) {
  %p = inttoptr i64 %rdi to ptr
  %x = load i64, ptr %p
  %z = icmp eq i64 %x, 0
  br i1 %z, label %out, label %in
in:
  %a = add i64 %rdi, 8
  call void @walk(i64 %a, i64 %rsi)
  br label %out
out:
  %q = inttoptr i64 %rsi to ptr
  store i16 7, ptr %q
  ret void
}
"#,
        );
        assert_eq!(ends[&0], [None, Some(2)]);
    }
}
