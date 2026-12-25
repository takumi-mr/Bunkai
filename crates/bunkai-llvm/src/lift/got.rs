//! Loads from the global offset table.
//!
//! Position-independent code finds a variable or a function that another file may define through
//! a slot of the GOT, which the dynamic loader fills before the program starts. What such a load
//! gives is known: the address of what the slot is for (`mov rax, [rip + slot]` sets `rax` to
//! `&stdout`).

use super::{Lifter, ident};

/// The variables of the C library whose size is known, in bits. The binary only has their names.
fn width(name: &str) -> Option<u32> {
    Some(match name {
        "stdin"
        | "stdout"
        | "stderr"
        | "environ"
        | "__environ"
        | "optarg"
        | "program_invocation_name"
        | "program_invocation_short_name"
        | "__progname"
        | "__progname_full" => 64,
        "optind" | "opterr" | "optopt" | "signgam" | "daylight" | "errno" | "__h_errno" => 32,
        _ => return None,
    })
}

/// It is the same wherever a function asks.
pub(crate) const THREAD_POINTER: &str =
    "declare i64 @__builtin_thread_pointer() memory(none) nounwind willreturn";

impl Lifter<'_> {
    /// The 64 bits that the slot at `a` holds once the program runs, when `a` is a slot of the GOT.
    pub(crate) fn got_value(&mut self, a: u64) -> Option<String> {
        let p = self.got_entry(a)?;
        let v = self.calc(format!("ptrtoint ptr {p} to i64"));
        if !self.prog.bin.got_imports.get(&a).is_some_and(|i| i.thread) {
            return Some(v);
        }
        // the code adds it to the thread pointer, which leaves the address of the variable
        let thread = self.thread_pointer();
        Some(self.calc(format!("sub i64 {v}, {thread}")))
    }

    /// Where the data of the running thread is.
    pub(crate) fn thread_pointer(&mut self) -> String {
        self.decls
            .entry("__builtin_thread_pointer".into())
            .or_insert_with(|| THREAD_POINTER.into());
        self.calc("call i64 @__builtin_thread_pointer()")
    }

    fn thread_width(&self, name: &str) -> Option<u32> {
        self.prog.bin.thread_data.width(name)
    }

    /// What the function of the TLS descriptor at `slot` gives: how far the variable is from the
    /// thread pointer. It is written as what `__tls_get_addr` would say.
    pub(crate) fn described(&mut self, slot: u64) -> Option<String> {
        self.prog.bin.thread_data.slots.get(&slot)?;
        let slot = self.global(slot);
        self.decls
            .entry("__tls_get_addr".into())
            .or_insert_with(|| {
                "declare i64 @__tls_get_addr(i64) memory(none) nounwind willreturn".into()
            });
        let v = self.calc(format!(
            "call i64 @__tls_get_addr(i64 ptrtoint (ptr {slot} to i64))"
        ));
        let thread = self.thread_pointer();
        Some(self.calc(format!("sub i64 {v}, {thread}")))
    }

    /// The pointer the slot at `a` holds.
    fn got_entry(&mut self, a: u64) -> Option<String> {
        if let Some(&target) = self.prog.bin.got.get(&a) {
            let data = |s: &bunkai_core::loader::Section| !s.exec;
            let known = self.prog.functions.contains_key(&target)
                || self.prog.bin.section_at(target).is_some_and(data);
            return known.then(|| self.global(target));
        }
        let import = self.prog.bin.got_imports.get(&a)?;
        let name = ident(&import.name);
        // a function or a variable of the binary itself under that name is something else
        if name == ident(&self.name_of(self.f.addr)) {
            return None;
        }
        if import.function {
            return Some(self.import_ref(&name));
        }
        let ty = self
            .thread_width(&import.name)
            .or_else(|| width(&name))
            .map_or("i8".into(), |b| format!("i{b}, align {}", b / 8));
        self.decls
            .entry(format!("g:{name}"))
            .or_insert_with(|| format!("@\"{name}\" = external global {ty}"));
        Some(format!("@\"{name}\""))
    }
}
