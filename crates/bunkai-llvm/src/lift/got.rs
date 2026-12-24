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
        "optind" | "opterr" | "optopt" | "signgam" | "daylight" => 32,
        _ => return None,
    })
}

impl Lifter<'_> {
    /// The pointer the slot at `a` holds once the program runs, when `a` is a slot of the GOT.
    pub(crate) fn got_entry(&mut self, a: u64) -> Option<String> {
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
        let ty = width(&name).map_or("i8".into(), |b| format!("i{b}, align {}", b / 8));
        self.decls
            .entry(format!("g:{name}"))
            .or_insert_with(|| format!("@\"{name}\" = external global {ty}"));
        Some(format!("@\"{name}\""))
    }
}
