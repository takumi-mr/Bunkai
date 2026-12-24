//! Functions that take a variable number of arguments (`void die(const char *fmt, ...)`).
//!
//! What `va_start` leaves in the machine code is a prologue that saves the argument registers, and
//! a structure that says where they went:
//!
//! ```text
//! frame.field_48 = rsi; .. frame.field_68 = r9;      va_list args;
//! frame.field_20 = 8; frame.field_24 = 0x30;         va_start(args, fmt);
//! frame.field_28 = <the arguments on the stack>;     vfprintf(stderr, fmt, args);
//! frame.field_30 = <the saved registers>;
//! vfprintf(stderr, fmt, &frame.field_20);
//! ```
//!
//! This finds the structure in the IR and takes it out of the stack frame. What else reads the
//! saved registers (`va_arg` leaves its steps in the code) finds them through the structure.
//! RISC-V has none: its `va_list` is the address of the first saved register.

use crate::ast::Ty;
use crate::ir::{Block, Func, Inst, Op, Term, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// How an architecture lays out its `va_list`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    X86_64,
    Arm64,
    RiscV64,
}

/// The names of the calls this makes (they print as `va_start` and `va_copy`).
pub(crate) const START: &str = "llvm.va_start";
pub(crate) const COPY: &str = "llvm.va_copy";

/// The type of a list in C.
pub(crate) const LIST: &str = "va_list";

/// What reserves a list in the IR.
fn alloca(layout: Layout) -> String {
    format!("alloca {LIST} {layout:?}")
}

/// The layout of the list that the instruction `text` reserves.
pub(crate) fn reserved(text: &str) -> Option<Layout> {
    [Layout::X86_64, Layout::Arm64, Layout::RiscV64]
        .into_iter()
        .find(|l| alloca(*l) == text)
}

/// A field of a `va_list`: its offset, its size and its name.
type Field = (i64, u32, &'static str);

const X86_FIELDS: &[Field] = &[
    (0, 4, "gp_offset"),
    (4, 4, "fp_offset"),
    (8, 8, "overflow_arg_area"),
    (16, 8, "reg_save_area"),
];
const ARM_FIELDS: &[Field] = &[
    (0, 8, "__stack"),
    (8, 8, "__gr_top"),
    (16, 8, "__vr_top"),
    (24, 4, "__gr_offs"),
    (28, 4, "__vr_offs"),
];

/// The size and the name of the field of a list at `at`.
pub(crate) fn field(layout: Layout, at: i64) -> Option<(u32, &'static str)> {
    let fields = match layout {
        Layout::X86_64 => X86_FIELDS,
        Layout::Arm64 => ARM_FIELDS,
        Layout::RiscV64 => &[],
    };
    fields.iter().find(|f| f.0 == at).map(|f| (f.1, f.2))
}

/// The type of the field `name` of a list.
pub(crate) fn field_type(name: &str) -> Option<Ty> {
    let f = X86_FIELDS.iter().chain(ARM_FIELDS).find(|f| f.2 == name)?;
    Some(if f.1 == 8 { Ty::Ptr } else { Ty::Int(32) })
}

/// The functions that take a format and a list: the position of the format (the list is the next
/// argument, and the last).
const TAKES_LIST: &[(&str, usize)] = &[
    ("vprintf", 0),
    ("vfprintf", 1),
    ("vdprintf", 1),
    ("vsprintf", 1),
    ("vsnprintf", 2),
    ("vasprintf", 1),
    ("vsyslog", 1),
    ("__vprintf_chk", 1),
    ("__vfprintf_chk", 2),
    ("__vdprintf_chk", 2),
    ("__vsprintf_chk", 3),
    ("__vsnprintf_chk", 4),
    ("__vasprintf_chk", 2),
    ("__vsyslog_chk", 2),
];

/// The position of the format among the arguments of a function that also takes a list.
pub(crate) fn format_of(name: &str) -> Option<usize> {
    TAKES_LIST.iter().find(|t| t.0 == name).map(|t| t.1)
}

impl Layout {
    /// How many integer argument registers there are.
    fn registers(self) -> i64 {
        match self {
            Layout::X86_64 => 6,
            Layout::Arm64 | Layout::RiscV64 => 8,
        }
    }
    fn list_size(self) -> i64 {
        match self {
            Layout::X86_64 => 24,
            Layout::Arm64 => 32,
            Layout::RiscV64 => 8,
        }
    }
}

/// What `va_start` says of the frame, as offsets into it.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Areas {
    /// where the first integer argument register is saved, or would be
    ints: i64,
    /// the end of the saved floating-point registers (AArch64)
    floats_end: Option<i64>,
    /// the first argument on the stack
    stack: i64,
    /// how many parameters have a name, where the code says it
    named: Option<i64>,
}

/// What an address in the frame is, once the frame no longer has it.
#[derive(Clone, Copy, PartialEq)]
enum Place {
    /// in the list at this offset
    List(i64, i64),
    /// this far from what a field of a list on entry holds
    Behind(&'static str, i64),
}

/// The stack frame, and the values that are addresses in it.
struct Frame {
    at: HashMap<String, i64>,
}

impl Frame {
    fn of(f: &Func) -> Option<Frame> {
        let base = f.blocks.first()?.insts.iter().find_map(|i| match &i.op {
            Op::Other(t) if t.trim_start().starts_with("alloca [") => i.dest.clone(),
            _ => None,
        })?;
        let mut frame = Frame {
            at: HashMap::from([(base, 0)]),
        };
        loop {
            let before = frame.at.len();
            for i in f.blocks.iter().flat_map(|b| &b.insts) {
                if let Some(d) = &i.dest
                    && !frame.at.contains_key(d)
                    && let Some(at) = frame.address(i)
                {
                    frame.at.insert(d.clone(), at);
                }
            }
            if frame.at.len() == before {
                return Some(frame);
            }
        }
    }

    fn offset(&self, v: &Value) -> Option<i64> {
        match v {
            Value::Local(n) => self.at.get(n).copied(),
            _ => None,
        }
    }

    /// The offset of the address that `i` computes.
    fn address(&self, i: &Inst) -> Option<i64> {
        let number = |v: &Value| match v {
            Value::Int(n) => i64::try_from(*n).ok(),
            _ => None,
        };
        match &i.op {
            Op::Copy(v) => self.offset(v),
            Op::Cast { op, v } if matches!(op.as_str(), "ptrtoint" | "inttoptr" | "bitcast") => {
                self.offset(v)
            }
            Op::Gep { ptr, idx } => {
                let [k] = &idx[..] else { return None };
                let size = i64::from(i.opty.bits() / 8).max(1);
                Some(self.offset(ptr)? + number(k)?.checked_mul(size)?)
            }
            Op::Bin { op, a, b } if op == "add" => match (self.offset(a), self.offset(b)) {
                (Some(at), None) => Some(at + number(b)?),
                (None, Some(at)) => Some(at + number(a)?),
                _ => None,
            },
            Op::Bin { op, a, b } if op == "sub" => Some(self.offset(a)? - number(b)?),
            // the same address on each way here
            Op::Phi { incoming } => {
                let at = self.offset(&incoming.first()?.0)?;
                let same = incoming.iter().all(|(v, _)| self.offset(v) == Some(at));
                same.then_some(at)
            }
            _ => None,
        }
    }
}

/// A store to the frame.
struct Store<'a> {
    block: usize,
    inst: usize,
    at: i64,
    bytes: i64,
    val: &'a Value,
}

/// `f` with its `va_start`, if it has one, and only the parameters it names.
pub fn recover(f: Func, layout: Layout) -> Func {
    if Frame::of(&f).is_none() {
        return f;
    }
    let tidy = without_extra(&f);
    match Recover::new(&tidy, layout).and_then(Recover::run) {
        Some(better) => better,
        None => f,
    }
}

/// `f` without what it hands to the functions that take a list beyond that list (what happened to
/// be in the registers and on the stack), and without what is only computed for that.
fn without_extra(f: &Func) -> Func {
    let mut f = f.clone();
    for i in f.blocks.iter_mut().flat_map(|b| &mut b.insts) {
        if let Op::Call {
            callee: Value::Global(g),
            args,
        } = &mut i.op
            && let Some(format) = format_of(g)
        {
            args.truncate(format + 2);
        }
    }
    loop {
        let used: HashSet<String> = uses(&f).into_keys().map(str::to_string).collect();
        let mut dropped = false;
        for b in &mut f.blocks {
            b.insts.retain(|i| {
                let needed = match (&i.dest, &i.op) {
                    (Some(d), Op::Load { .. } | Op::Cast { .. } | Op::Bin { .. }) => {
                        used.contains(d)
                    }
                    _ => true,
                };
                dropped |= !needed;
                needed
            });
        }
        if !dropped {
            return f;
        }
    }
}

/// The instructions that read each value (block, position).
fn uses(f: &Func) -> HashMap<&str, Vec<(usize, usize)>> {
    let mut found: HashMap<&str, Vec<(usize, usize)>> = HashMap::new();
    for (b, block) in f.blocks.iter().enumerate() {
        for (k, i) in block.insts.iter().enumerate() {
            for v in i.op.values() {
                if let Value::Local(n) = v {
                    found.entry(n).or_default().push((b, k));
                }
            }
        }
        if let Term::CondBr(v, ..) | Term::Ret(Some(v)) | Term::Switch { v, .. } = &block.term
            && let Value::Local(n) = v
        {
            found.entry(n).or_default().push((b, block.insts.len()));
        }
    }
    found
}

struct Recover<'a> {
    f: &'a Func,
    layout: Layout,
    frame: Frame,
    areas: Areas,
    /// offset of a list in the frame -> its variable
    lists: BTreeMap<i64, String>,
    /// instructions to leave out, by block and position
    gone: HashSet<(usize, usize)>,
    /// calls to put in place of an instruction
    calls: HashMap<(usize, usize), Inst>,
    /// integer parameters in registers and on the stack, by name
    params: HashMap<&'a str, i64>,
    /// how many names were made
    made: usize,
    /// the parameters the function names
    named: i64,
    /// field of that list -> the variable that holds its value on entry
    held: BTreeMap<&'static str, String>,
    /// RISC-V: something other than a call takes the list
    read_on_entry: bool,
}

fn local(n: &str) -> Value {
    Value::Local(n.to_string())
}

fn inst(dest: Option<String>, ty: Ty, opty: Ty, op: Op) -> Inst {
    Inst {
        dest,
        ty,
        opty,
        op,
        loc: None,
    }
}

fn call(name: &str, args: Vec<Value>, loc: Option<u32>) -> Inst {
    Inst {
        loc,
        ..inst(
            None,
            Ty::Void,
            Ty::Void,
            Op::Call {
                callee: Value::Global(name.to_string()),
                args,
            },
        )
    }
}

fn values_mut(op: &mut Op) -> Vec<&mut Value> {
    match op {
        Op::Bin { a, b, .. } | Op::Icmp { a, b, .. } | Op::Fcmp { a, b, .. } => vec![a, b],
        Op::Cast { v, .. } | Op::Copy(v) => vec![v],
        Op::Select { c, a, b } => vec![c, a, b],
        Op::Load { ptr } => vec![ptr],
        Op::Store { val, ptr } => vec![val, ptr],
        Op::Gep { ptr, idx } => std::iter::once(ptr).chain(idx).collect(),
        Op::Call { callee, args } => std::iter::once(callee).chain(args).collect(),
        Op::Phi { incoming } => incoming.iter_mut().map(|(v, _)| v).collect(),
        Op::Dbg { .. } | Op::Other(_) => vec![],
    }
}

fn stores<'a>(f: &'a Func, frame: &Frame) -> Vec<Store<'a>> {
    let mut found = vec![];
    for (block, b) in f.blocks.iter().enumerate() {
        for (k, i) in b.insts.iter().enumerate() {
            if let Op::Store { val, ptr } = &i.op
                && let Some(at) = frame.offset(ptr)
            {
                found.push(Store {
                    block,
                    inst: k,
                    at,
                    bytes: i64::from(i.opty.bits() / 8),
                    val,
                });
            }
        }
    }
    found
}

/// Where the integer constants of a block go: offset -> the 32 bits there.
fn constants(stores: &[&Store]) -> HashMap<i64, (i32, usize)> {
    let mut found = HashMap::new();
    for s in stores {
        if let Value::Int(n) = s.val {
            if s.bytes == 4 {
                found.insert(s.at, (*n as i32, s.inst));
            } else if s.bytes == 8 {
                found.insert(s.at, (*n as i32, s.inst));
                found.insert(s.at + 4, ((*n >> 32) as i32, s.inst));
            }
        }
    }
    found
}

/// A place where a list is filled in.
struct Start {
    list: i64,
    block: usize,
    /// the stores that do it
    insts: BTreeSet<usize>,
    areas: Areas,
}

fn starts(stores: &[Store], frame: &Frame, layout: Layout) -> Vec<Start> {
    let mut found = vec![];
    let blocks: BTreeSet<usize> = stores.iter().map(|s| s.block).collect();
    for block in blocks {
        let here: Vec<&Store> = stores.iter().filter(|s| s.block == block).collect();
        let numbers = constants(&here);
        // the last one: a list may be filled in again
        let address = |at: i64| {
            here.iter()
                .rev()
                .find(|s| s.at == at && s.bytes == 8)
                .and_then(|s| Some((frame.offset(s.val)?, s.inst)))
        };
        let lists: BTreeSet<i64> = here.iter().map(|s| s.at).collect();
        for list in lists {
            let start = match layout {
                Layout::X86_64 => (|| {
                    let list = list - 8;
                    let ((stack, a), (ints, b)) = (address(list + 8)?, address(list + 16)?);
                    let (gp, fp) = (numbers.get(&list), numbers.get(&(list + 4)));
                    // named floating-point parameters are not told apart from the others
                    if fp.is_some_and(|f| f.0 != 48)
                        || gp.is_some_and(|g| !(0..=48).contains(&g.0) || g.0 % 8 != 0)
                        || gp.is_none() && fp.is_none()
                        || ints >= stack
                    {
                        return None;
                    }
                    Some(Start {
                        list,
                        block,
                        insts: [a, b]
                            .into_iter()
                            .chain(gp.iter().chain(&fp).map(|n| n.1))
                            .collect(),
                        areas: Areas {
                            ints,
                            floats_end: None,
                            stack,
                            // all of them: or the function saves none, as it takes no integers
                            named: gp.map(|g| i64::from(g.0) / 8).filter(|n| *n < 6),
                        },
                    })
                })(),
                Layout::Arm64 => (|| {
                    let ((stack, a), (ints_end, b)) = (address(list)?, address(list + 8)?);
                    let floats = address(list + 16);
                    let offs = numbers.get(&(list + 24))?;
                    let float_offs = numbers.get(&(list + 28));
                    if !(-64..=0).contains(&offs.0)
                        || offs.0 % 8 != 0
                        || float_offs.is_some_and(|f| !matches!(f.0, 0 | -128))
                        || ints_end > stack
                    {
                        return None;
                    }
                    Some(Start {
                        list,
                        block,
                        insts: [a, b, offs.1]
                            .into_iter()
                            .chain(floats.map(|f| f.1))
                            .chain(float_offs.map(|f| f.1))
                            .collect(),
                        areas: Areas {
                            ints: ints_end - 64,
                            floats_end: floats.map(|f| f.0),
                            stack,
                            // (as above)
                            named: Some(8 + i64::from(offs.0) / 8).filter(|n| *n < 8),
                        },
                    })
                })(),
                Layout::RiscV64 => None,
            };
            found.extend(start);
        }
    }
    found
}

impl<'a> Recover<'a> {
    fn new(f: &'a Func, layout: Layout) -> Option<Self> {
        let frame = Frame::of(f)?;
        let params = f
            .params
            .iter()
            .enumerate()
            .map(|(k, p)| (p.0.as_str(), k as i64))
            .collect();
        let mut r = Recover {
            f,
            layout,
            frame,
            areas: Areas {
                ints: 0,
                floats_end: None,
                stack: 0,
                named: None,
            },
            lists: BTreeMap::new(),
            gone: HashSet::new(),
            calls: HashMap::new(),
            params,
            made: 0,
            named: 0,
            held: BTreeMap::new(),
            read_on_entry: false,
        };
        let all = stores(f, &r.frame);
        if layout == Layout::RiscV64 {
            r.areas = r.saved_below_stack(&all)?;
        } else {
            r.find_lists(&all)?;
        }
        // what the prologue does
        for s in &all {
            if r.is_save(s) {
                r.gone.insert((s.block, s.inst));
            }
        }
        if layout == Layout::RiscV64 {
            r.unread_list(&all);
        }
        r.named = match r.areas.named {
            Some(n) => n,
            None => r.used_registers(),
        };
        (r.named > 0).then_some(r)
    }

    /// The position of the parameter that `v` is.
    fn param(&self, v: &Value) -> Option<i64> {
        match v {
            Value::Local(n) => self.params.get(n.as_str()).copied(),
            _ => None,
        }
    }

    /// RISC-V: the registers saved in a row right below the arguments on the stack.
    fn saved_below_stack(&self, all: &[Store]) -> Option<Areas> {
        let count = self.layout.registers();
        let (last, first_block) = (count - 1, 0);
        all.iter()
            .filter(|s| s.block == first_block && self.param(s.val) == Some(last))
            .find_map(|s| {
                let ints = s.at - 8 * last;
                let named = (0..count).rev().take_while(|k| {
                    all.iter()
                        .any(|s| self.param(s.val) == Some(*k) && s.at == ints + 8 * k)
                });
                let areas = Areas {
                    ints,
                    floats_end: None,
                    stack: ints + 8 * count,
                    named: Some(count - named.count() as i64),
                };
                // their address goes somewhere
                let list = ints + 8 * areas.named?;
                let used = self
                    .f
                    .blocks
                    .iter()
                    .flat_map(|b| &b.insts)
                    .filter(|i| self.frame.address(i).is_none())
                    .any(|i| match &i.op {
                        Op::Load { .. } => false,
                        Op::Store { val, .. } => self.frame.offset(val) == Some(list),
                        op => op
                            .values()
                            .iter()
                            .any(|v| self.frame.offset(v) == Some(list)),
                    });
                used.then_some(areas)
            })
    }

    /// RISC-V: a `va_list` in the frame that nothing reads, as its value is known.
    fn unread_list(&mut self, all: &[Store]) {
        let list = self.areas.ints + 8 * self.areas.named.unwrap_or(0);
        let slots = all
            .iter()
            .filter(|s| self.frame.offset(s.val) == Some(list));
        for s in slots {
            let read = self.instructions().any(|(_, _, i)| {
                let mut values = i.op.values();
                if let Op::Store { .. } = &i.op {
                    values.pop();
                }
                self.frame.address(i).is_none()
                    && values.iter().any(|v| self.frame.offset(v) == Some(s.at))
            });
            if !read {
                self.gone.insert((s.block, s.inst));
            }
        }
    }

    /// Finds the lists, and what is a copy of one.
    fn find_lists(&mut self, all: &[Store]) -> Option<()> {
        let starts = starts(all, &self.frame, self.layout);
        self.areas = starts.first()?.areas;
        for s in &starts {
            let a = s.areas;
            if (a.ints, a.stack) != (self.areas.ints, self.areas.stack) {
                return None;
            }
            self.areas.named = self.areas.named.or(a.named);
            self.areas.floats_end = self.areas.floats_end.or(a.floats_end);
            if a.named.is_some() && a.named != self.areas.named {
                return None;
            }
            self.lists.entry(s.list).or_default();
        }
        let copies = self.copies(all);
        for c in &copies {
            self.lists.entry(c.to).or_default();
        }
        // apart from each other
        let size = self.layout.list_size();
        let places: Vec<i64> = self.lists.keys().copied().collect();
        if places.windows(2).any(|w| w[1] < w[0] + size) {
            return None;
        }
        // a copy nobody reads
        let mut read: HashMap<i64, usize> = HashMap::new();
        let filled: HashSet<(usize, usize)> = starts
            .iter()
            .flat_map(|s| s.insts.iter().map(|i| (s.block, *i)))
            .chain(copies.iter().flat_map(|c| c.insts.iter().copied()))
            .collect();
        let uses = uses(self.f);
        for (b, k, i) in self.instructions() {
            if self.frame.address(i).is_some() || filled.contains(&(b, k)) {
                continue;
            }
            // read only to be copied
            if let (Some(d), Op::Load { ptr }) = (&i.dest, &i.op)
                && self
                    .frame
                    .offset(ptr)
                    .is_some_and(|at| self.list_at(at).is_some())
                && let Some(at) = uses.get(d.as_str())
                && at.iter().all(|u| filled.contains(u))
            {
                self.gone.insert((b, k));
                continue;
            }
            for v in i.op.values() {
                if let Some(list) = self.frame.offset(v).and_then(|at| self.list_at(at)) {
                    *read.entry(list).or_default() += 1;
                }
            }
        }
        let mut copies = copies;
        loop {
            let before = copies.len();
            let sources: Vec<i64> = copies.iter().map(|c| c.from).collect();
            copies.retain(|c| {
                let needed = read.contains_key(&c.to) || sources.contains(&c.to);
                if !needed {
                    self.gone.extend(&c.insts);
                }
                needed
            });
            if copies.len() == before {
                break;
            }
        }
        for (k, s) in starts.iter().map(|s| s.list).chain(places).enumerate() {
            let name = if k == 0 {
                "args".into()
            } else {
                format!("args_{}", k + 1)
            };
            let named = self.lists.entry(s).or_default();
            if named.is_empty() {
                *named = name;
            }
        }
        // the copy AArch64 passes by reference, of a list with no other use, is that list
        for c in &copies {
            let once = copies.iter().filter(|x| x.from == c.from).count() == 1
                && copies.iter().filter(|x| x.to == c.to).count() == 1
                && !read.contains_key(&c.from)
                && !starts.iter().any(|s| s.list == c.to);
            self.gone.extend(&c.insts);
            if once {
                let name = self.lists[&c.from].clone();
                self.lists.insert(c.to, name);
            } else {
                let last = *c.insts.iter().max()?;
                let (to, from) = (&self.lists[&c.to], &self.lists[&c.from]);
                let loc = self.f.blocks[last.0].insts[last.1].loc;
                self.calls
                    .insert(last, call(COPY, vec![local(to), local(from)], loc));
            }
        }
        for s in &starts {
            self.gone.extend(s.insts.iter().map(|i| (s.block, *i)));
            let last = (s.block, *s.insts.last()?);
            let loc = self.f.blocks[last.0].insts[last.1].loc;
            let list = local(&self.lists[&s.list]);
            self.calls.insert(last, call(START, vec![list], loc));
        }
        Some(())
    }

    fn instructions(&self) -> impl Iterator<Item = (usize, usize, &'a Inst)> + use<'a> {
        let blocks = self.f.blocks.iter().enumerate();
        blocks.flat_map(|(b, block)| {
            let insts = block.insts.iter().enumerate();
            insts.map(move |(k, i)| (b, k, i))
        })
    }

    /// The list that the address `at` is in.
    fn list_at(&self, at: i64) -> Option<i64> {
        let (&list, _) = self.lists.range(..=at).next_back()?;
        (at < list + self.layout.list_size()).then_some(list)
    }

    /// Stores of what was loaded from a list, piece by piece.
    fn copies(&self, all: &[Store]) -> Vec<Copied> {
        let mut loads: HashMap<&str, (i64, usize)> = HashMap::new();
        for (_, k, i) in self.instructions() {
            if let (Some(d), Op::Load { ptr }) = (&i.dest, &i.op)
                && let Some(at) = self.frame.offset(ptr)
            {
                loads.insert(d, (at, k));
            }
        }
        let size = self.layout.list_size();
        let mut known: BTreeSet<i64> = self.lists.keys().copied().collect();
        let mut found: Vec<Copied> = vec![];
        loop {
            let before = found.len();
            for first in all.iter().filter(|s| s.bytes == 16) {
                let Value::Local(v) = first.val else { continue };
                let Some(&(from, _)) = loads.get(v.as_str()) else {
                    continue;
                };
                let key = (first.block, first.inst);
                if !known.contains(&from) || found.iter().any(|c| c.insts.contains(&key)) {
                    continue;
                }
                let rest = all.iter().find(|s| {
                    s.block == first.block
                        && s.at == first.at + 16
                        && s.bytes == size - 16
                        && match s.val {
                            Value::Local(v) if loads.contains_key(v.as_str()) => {
                                loads[v.as_str()].0 == from + 16
                            }
                            // the last field, whose value is known
                            v => self.frame.offset(v) == Some(self.areas.ints),
                        }
                });
                if let Some(rest) = rest {
                    found.push(Copied {
                        from,
                        to: first.at,
                        insts: vec![key, (rest.block, rest.inst)],
                    });
                    known.insert(first.at);
                }
            }
            if found.len() == before {
                return found;
            }
        }
    }

    /// Does the prologue save an argument register here (or the caller pass one)?
    fn is_save(&self, s: &Store) -> bool {
        let a = &self.areas;
        let count = self.layout.registers();
        match self.param(s.val) {
            Some(k) if k < count => s.at == a.ints + 8 * k,
            Some(k) => s.at == a.stack + 8 * (k - count),
            None => {
                let floats = match self.layout {
                    Layout::X86_64 => a.ints + 48..a.ints + 176,
                    Layout::Arm64 => match a.floats_end {
                        Some(end) => end - 128..end,
                        None => return false,
                    },
                    Layout::RiscV64 => return false,
                };
                floats.contains(&s.at) && s.bytes == 16
            }
        }
    }

    /// How many leading registers the code reads.
    fn used_registers(&self) -> i64 {
        let mut most = 0;
        for (b, k, i) in self.instructions() {
            if self.gone.contains(&(b, k)) {
                continue;
            }
            let along = matches!(i.op, Op::Call { .. });
            for (at, v) in i.op.values().into_iter().enumerate() {
                match self.param(v) {
                    Some(k) if !(along && at as i64 == k + 1) => most = most.max(k + 1),
                    _ => {}
                }
            }
        }
        for b in &self.f.blocks {
            if let Term::CondBr(v, ..) | Term::Ret(Some(v)) | Term::Switch { v, .. } = &b.term {
                most = most.max(self.param(v).map_or(0, |k| k + 1));
            }
        }
        most
    }

    /// What the address `at` in the frame is now. `offset`: a number is added to it that is not
    /// constant, as `va_arg` does to the end of the saved registers on AArch64.
    fn place(&self, at: i64, offset: bool) -> Option<Place> {
        if let Some(list) = self.list_at(at) {
            return Some(Place::List(list, at - list));
        }
        let a = &self.areas;
        match self.layout {
            Layout::X86_64 => {
                // no room for the floating-point ones where none are read
                if (a.ints..a.stack.min(a.ints + 176)).contains(&at) {
                    Some(Place::Behind("reg_save_area", at - a.ints))
                } else {
                    (at >= a.stack).then(|| Place::Behind("overflow_arg_area", at - a.stack))
                }
            }
            Layout::Arm64 => {
                let ints_end = a.ints + 64;
                // the areas may touch: an offset is added to the end of one
                if let Some(end) = a.floats_end
                    && ((end - 128..end).contains(&at) || at == end && (offset || end < a.stack))
                {
                    Some(Place::Behind("__vr_top", at - end))
                } else if (a.ints..ints_end).contains(&at) || at == ints_end && offset {
                    Some(Place::Behind("__gr_top", at - ints_end))
                } else {
                    (at >= a.stack).then(|| Place::Behind("__stack", at - a.stack))
                }
            }
            Layout::RiscV64 => {
                let list = a.ints + 8 * self.named;
                (at >= list).then(|| Place::Behind("", at - list))
            }
        }
    }

    fn fresh(&mut self) -> String {
        self.made += 1;
        format!("va.{}", self.made)
    }

    /// The value on entry of a field of the list, as a pointer.
    fn held(&mut self, field: &'static str, out: &mut Vec<Inst>) -> Value {
        if self.layout == Layout::RiscV64 {
            // never changed: read again at each use
            self.read_on_entry = true;
            let v = self.fresh();
            let list = local("args");
            out.push(inst(
                Some(v.clone()),
                Ty::Ptr,
                Ty::Ptr,
                Op::Load { ptr: list },
            ));
            return Value::Local(v);
        }
        if let Some(v) = self.held.get(field) {
            return local(v);
        }
        let v = self.fresh();
        self.held.insert(field, v.clone());
        Value::Local(v)
    }

    /// The instructions that compute the address `place`, and its value.
    fn materialise(&mut self, place: Place, int: bool, access: bool) -> (Vec<Inst>, Value) {
        let mut out = vec![];
        let (base, delta) = match place {
            Place::List(list, k) => (local(&self.lists[&list]), k),
            Place::Behind(field, k) => (self.held(field, &mut out), k),
        };
        let mut v = base;
        if delta != 0 || access && matches!(place, Place::List(..)) {
            let n = self.fresh();
            out.push(inst(
                Some(n.clone()),
                Ty::Ptr,
                Ty::Int(8),
                Op::Gep {
                    ptr: v,
                    idx: vec![Value::Int(delta.into())],
                },
            ));
            v = Value::Local(n);
        }
        if int {
            let n = self.fresh();
            out.push(inst(
                Some(n.clone()),
                Ty::Int(64),
                Ty::Ptr,
                Op::Cast {
                    op: "ptrtoint".into(),
                    v,
                },
            ));
            v = Value::Local(n);
        }
        (out, v)
    }

    /// The register or stack slot of an argument without a name, as a value.
    fn argument(&mut self, k: i64) -> (Vec<Inst>, Value) {
        let count = self.layout.registers();
        let at = match k < count {
            true => self.areas.ints + 8 * k,
            false => self.areas.stack + 8 * (k - count),
        };
        let Some(place) = self.place(at, false) else {
            return (vec![], Value::Undef);
        };
        let (mut out, ptr) = self.materialise(place, false, false);
        let n = self.fresh();
        out.push(inst(
            Some(n.clone()),
            Ty::Int(64),
            Ty::Int(64),
            Op::Load { ptr },
        ));
        (out, Value::Local(n))
    }

    /// What to use in place of `v` as operand `k` of `op`.
    fn replace(
        &mut self,
        v: &Value,
        op: &Op,
        ty: &Ty,
        k: usize,
    ) -> Option<Option<(Vec<Inst>, Value)>> {
        if let Some(p) = self.param(v) {
            if p < self.named || crate::structure::is_float(&self.f.params[p as usize].1) {
                return Some(None);
            }
            // what the register held on entry goes on to a call that need not take it
            if matches!(op, Op::Call { .. }) && k as i64 == p + 1 {
                return Some(Some((vec![], Value::Undef)));
            }
            return Some(Some(self.argument(p)));
        }
        let Some(at) = self.frame.offset(v) else {
            return Some(None);
        };
        let moves = matches!(op, Op::Bin { op, .. } if op == "add");
        let Some(place) = self.place(at, moves) else {
            return Some(None);
        };
        let access = match op {
            Op::Load { .. } => true,
            Op::Store { .. } => k == 1,
            _ => false,
        };
        if access
            && let Place::List(_, d) = place
            && field(self.layout, d).is_none_or(|f| f.0 != ty.bits() / 8)
        {
            return None;
        }
        let int = !access && matches!(v, Value::Local(n) if self.is_int(n));
        Some(Some(self.materialise(place, int, access)))
    }

    /// RISC-V: does this call take the list? It gets one that starts anew: elsewhere than on RISC-V
    /// a call uses up what it is given.
    fn riscv_list(&self, op: &Op) -> bool {
        let list = self.areas.ints + 8 * self.named;
        self.layout == Layout::RiscV64
            && matches!(op, Op::Call { args, .. }
                if args.iter().any(|a| self.frame.offset(a) == Some(list)))
    }

    fn is_int(&self, n: &str) -> bool {
        self.instructions()
            .any(|(_, _, i)| i.dest.as_deref() == Some(n) && i.ty != Ty::Ptr)
    }

    fn run(mut self) -> Option<Func> {
        let f = self.f;
        let mut blocks: Vec<Block> = Vec::with_capacity(f.blocks.len());
        // what goes before the end of a block, for the merges after it
        let mut at_end: HashMap<String, Vec<Inst>> = HashMap::new();
        let last = Value::Local(f.params.get(self.named as usize - 1)?.0.clone());
        for (b, block) in f.blocks.iter().enumerate() {
            let mut insts = vec![];
            for (k, i) in block.insts.iter().enumerate() {
                if let Some(c) = self.calls.get(&(b, k)) {
                    insts.push(c.clone());
                    continue;
                }
                if self.gone.contains(&(b, k)) {
                    continue;
                }
                let mut i = i.clone();
                // the addresses are made where they are used
                if self.frame.address(&i).is_none() {
                    let original = i.op.clone();
                    let ty = match &original {
                        Op::Store { .. } => i.opty.clone(),
                        _ => i.ty.clone(),
                    };
                    let start = self.riscv_list(&original).then(|| {
                        let start = call(START, vec![local("args")], i.loc);
                        (start, self.read_on_entry)
                    });
                    if let Some((start, _)) = &start {
                        insts.push(start.clone());
                    }
                    for (at, v) in values_mut(&mut i.op).into_iter().enumerate() {
                        let Some((before, new)) = self.replace(v, &original, &ty, at)? else {
                            continue;
                        };
                        *v = new;
                        match &original {
                            Op::Phi { incoming } => at_end
                                .entry(incoming[at].1.clone())
                                .or_default()
                                .extend(before),
                            _ => insts.extend(before),
                        }
                    }
                    if let Some((_, before)) = start {
                        self.read_on_entry = before;
                    }
                }
                insts.push(i);
            }
            let mut term = block.term.clone();
            if let Term::CondBr(v, ..) | Term::Ret(Some(v)) | Term::Switch { v, .. } = &mut term
                && let Some((before, new)) =
                    self.replace(v, &Op::Copy(v.clone()), &Ty::Int(64), 0)?
            {
                insts.extend(before);
                *v = new;
            }
            blocks.push(Block {
                insts,
                term,
                ..block.clone()
            });
        }
        for b in &mut blocks {
            b.insts.extend(at_end.remove(&b.label).unwrap_or_default());
        }
        self.enter(&mut blocks, &last);
        for i in blocks.iter_mut().flat_map(|b| &mut b.insts) {
            if let Op::Call {
                callee: Value::Global(g),
                args,
            } = &mut i.op
            {
                if g == START && args.len() == 1 {
                    args.push(last.clone());
                } else if let Some(format) = format_of(g) {
                    args.truncate(format + 2);
                }
            }
        }
        let mut better = Func {
            blocks,
            variadic: true,
            ..f.clone()
        };
        better.params.truncate(self.named as usize);
        // a value nothing defines any more: not what this looks like
        let dropped: HashSet<&str> = f.params[self.named as usize..]
            .iter()
            .map(|p| p.0.as_str())
            .collect();
        let whole = better
            .blocks
            .iter()
            .flat_map(|b| &b.insts)
            .flat_map(|i| i.op.values())
            .all(|v| !matches!(v, Value::Local(n) if dropped.contains(n.as_str())));
        whole.then_some(better)
    }

    /// Declares the lists, and fills the one that says where the saved registers are.
    fn enter(&mut self, blocks: &mut [Block], last: &Value) {
        let mut names: BTreeSet<String> = self
            .calls
            .values()
            .filter_map(|c| match &c.op {
                Op::Call { args, .. } => match &args[0] {
                    Value::Local(n) => Some(n.clone()),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        let mut head = vec![];
        if self.layout == Layout::RiscV64 {
            names.insert("args".into());
            if self.read_on_entry {
                head.push(call(START, vec![local("args"), last.clone()], None));
            }
        } else if !self.held.is_empty() {
            // the only `va_start` of the function may as well come first
            let starts: Vec<(usize, usize)> = blocks
                .iter()
                .enumerate()
                .flat_map(|(b, block)| {
                    let insts = block.insts.iter().enumerate();
                    insts
                        .filter(|(_, i)| is_call(i, START))
                        .map(move |(k, _)| (b, k))
                })
                .collect();
            let list = match starts[..] {
                [(b, k)] => {
                    let start = blocks[b].insts.remove(k);
                    match &start.op {
                        Op::Call { args, .. } => args[0].clone(),
                        _ => return,
                    }
                }
                _ => {
                    names.insert("entry_args".into());
                    local("entry_args")
                }
            };
            head.push(call(START, vec![list.clone(), last.clone()], None));
            for (name, v) in std::mem::take(&mut self.held) {
                let fields = X86_FIELDS.iter().chain(ARM_FIELDS);
                let at = fields.clone().find(|f| f.2 == name).map_or(0, |f| f.0);
                let p = self.fresh();
                head.push(inst(
                    Some(p.clone()),
                    Ty::Ptr,
                    Ty::Int(8),
                    Op::Gep {
                        ptr: list.clone(),
                        idx: vec![Value::Int(at.into())],
                    },
                ));
                let ptr = Value::Local(p);
                head.push(inst(Some(v), Ty::Ptr, Ty::Ptr, Op::Load { ptr }));
            }
        }
        let layout = self.layout;
        let declared = names.into_iter().map(|n| {
            let op = Op::Other(alloca(layout));
            inst(Some(n), Ty::Ptr, Ty::Ptr, op)
        });
        let entry = &mut blocks[0].insts;
        entry.splice(0..0, declared.chain(head));
    }
}

/// A list copied to another place: the stores that do it.
struct Copied {
    from: i64,
    to: i64,
    insts: Vec<(usize, usize)>,
}

fn is_call(i: &Inst, name: &str) -> bool {
    matches!(&i.op, Op::Call { callee: Value::Global(g), .. } if g == name)
}
