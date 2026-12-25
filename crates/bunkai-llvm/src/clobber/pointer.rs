//! The floating-point arguments and results of calls through a pointer.
//!
//! Nothing declares what such a callee takes. What the caller does with the registers tells:
//!
//! - Every call may change the floating-point argument registers. One that is read after the call,
//!   before it is written, holds the result.
//! - A compiler writes no register in vain. A value that is written to an argument register before
//!   the call and read by nothing else is for the callee.
//!
//! A value that the caller got in the register itself and only passes on is not told from one it
//! ignores, unless an argument register after it is set for the call.

use super::*;

/// The floating-point signature of the callee, for each call through a pointer in `f` that shows
/// one, by the address of the call.
pub(crate) fn pointer_calls(prog: &Program, f: &Function, abi: &Abi) -> HashMap<u64, FloatSig> {
    let mut found = HashMap::new();
    let through_pointer = |i: &Insn| i.flow == Flow::IndirectCall;
    if abi.float_args.is_empty()
        || abi.uses_go_stack()
        || !abi.results.is_empty()
        || !f.blocks.iter().flat_map(|b| &b.insns).any(through_pointer)
    {
        return found;
    }
    let c = Convention::new(abi, result_register(prog));
    let summaries = shared(prog, abi, c);
    let exit = summaries.exit(f.addr, c);
    let blocks = blocks_of(prog, f);
    let entry = liveness(&blocks, exit, &summaries, c);
    // what is live after each step
    let after: Vec<Vec<Set>> = blocks
        .iter()
        .map(|b| {
            let mut live = (b.succs.iter()).fold(0, |s, t| s | entry.get(t).copied().unwrap_or(0));
            let mut all: Vec<Set> = (b.steps.iter().rev())
                .map(|s| {
                    let after = live;
                    live = before(s, live, exit, &summaries, c, &mut |_, _| {});
                    after
                })
                .collect();
            all.reverse();
            all
        })
        .collect();
    // the argument registers that hold a value nothing has read, whichever way control came
    let waiting = |s: &Step, live: Set, held: Set| match s.transfer {
        Transfer::None if s.writes == Set::MAX => 0,
        Transfer::None => held & !s.writes | s.writes & c.floats & !live,
        Transfer::Call => {
            // `fp(mean(..))`
            let returns = s
                .target
                .is_some_and(|t| summaries.float_results.contains(&t));
            if returns { c.float_result() & !live } else { 0 }
        }
        _ => held,
    };
    let mut held: HashMap<u64, Set> = blocks.iter().map(|b| (b.start, c.floats)).collect();
    held.insert(f.addr, 0);
    loop {
        let mut changed = false;
        for (b, after) in blocks.iter().zip(&after) {
            let out =
                (b.steps.iter().zip(after)).fold(held[&b.start], |h, (s, l)| waiting(s, *l, h));
            for t in &b.succs {
                if let Some(h) = held.get_mut(t)
                    && *h & out != *h
                {
                    *h &= out;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    let types = Types::new(prog, f);
    for (k, (b, after)) in blocks.iter().zip(&after).enumerate() {
        let mut held = held[&b.start];
        for (n, (s, live)) in b.steps.iter().zip(after).enumerate() {
            if s.transfer == Transfer::Call
                && s.target.is_none()
                && f.blocks[k].insns.get(n).is_some_and(through_pointer)
            {
                let last = (abi.float_args.iter()).rposition(|&r| held & bit(r) != 0);
                let mut params: Vec<_> = (0..last.map_or(0, |l| l + 1))
                    .map(|p| {
                        let r = abi.float_args[p];
                        (!abi.positional() || held & bit(r) != 0)
                            .then(|| types.written(k, n, r, &mut HashSet::new()))
                    })
                    .collect();
                // from a vector on, nothing is known
                if let Some(v) = params.iter().position(|t| *t == Some(Written::Vector)) {
                    params.truncate(v);
                }
                let sig = FloatSig {
                    params: params.into_iter().map(|t| t.map(|t| t.name())).collect(),
                    result: (live & c.float_result() != 0)
                        .then(|| types.read(k, n + 1, abi.float_args[0]))
                        .and_then(|t| (t != Written::Vector).then(|| t.name())),
                    ..Default::default()
                };
                if sig != FloatSig::default() {
                    found.insert(s.at, sig);
                }
            }
            held = waiting(s, *live, held);
        }
    }
    found
}

/// What a register holds, as the instructions that write or read it tell.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Written {
    Scalar(&'static str),
    /// more than one number, which is no `double` or `float`
    Vector,
    Open,
}

impl Written {
    fn name(self) -> &'static str {
        match self {
            Written::Scalar(t) => t,
            _ => "double",
        }
    }
}

/// What an instruction tells about a register.
enum Told {
    Nothing,
    As(Written),
    /// it holds what this one does
    Copy(usize),
}

struct Types<'a> {
    f: &'a Function,
    starts: BTreeSet<u64>,
    /// `None` on x86-64
    lowered: Option<Vec<Vec<Option<Semantics>>>>,
}

impl<'a> Types<'a> {
    fn new(prog: &Program, f: &'a Function) -> Self {
        let arch = prog.bin.info.arch;
        let plugin = prog.arch_plugin();
        Types {
            f,
            starts: f.blocks.iter().map(|b| b.start).collect(),
            lowered: (arch != Arch::X86_64).then(|| {
                (f.blocks.iter())
                    .map(|b| plugin.lift_block(arch, &b.insns))
                    .collect()
            }),
        }
    }

    /// What was last written to `r` before instruction `n` of block `k`.
    fn written(
        &self,
        k: usize,
        n: usize,
        mut r: usize,
        seen: &mut HashSet<(usize, usize)>,
    ) -> Written {
        for n in (0..n).rev() {
            match self.writes(k, n, r) {
                Told::Nothing => {}
                Told::As(t) => return t,
                Told::Copy(from) => r = from,
            }
        }
        if !seen.insert((k, r)) {
            return Written::Open;
        }
        let start = self.f.blocks[k].start;
        let mut from = (self.f.blocks.iter().enumerate())
            .filter(|(_, b)| b.succs.contains(&start))
            .map(|(p, b)| self.written(p, b.insns.len(), r, seen));
        // all of them are of one type: the first that tells
        from.find(|t| *t != Written::Open).unwrap_or(Written::Open)
    }

    fn writes(&self, k: usize, n: usize, r: usize) -> Told {
        let i = &self.f.blocks[k].insns[n];
        if let Some(lowered) = &self.lowered {
            let effects = lowered[k][n].iter().flat_map(|s| &s.effects).rev();
            for &e in effects {
                let Some(d) = effect_regs(e).1.filter(|d| usize::from(d.id) == r) else {
                    continue;
                };
                return match (width_type(d), e) {
                    (Some(t), _) => Told::As(Written::Scalar(t)),
                    (None, Effect::Move(_, Value::Reg(from))) => Told::Copy(usize::from(from.id)),
                    _ => Told::As(Written::Vector),
                };
            }
            return Told::Nothing;
        }
        let ops = operand::split(&i.op_str);
        let step = x86_step(i, None, &self.starts);
        if i.flow != Flow::Seq || step.writes & bit(r) == 0 {
            return Told::Nothing;
        }
        let m = i.mnemonic.strip_prefix('v').unwrap_or(&i.mnemonic);
        if zeroing(&i.mnemonic, &ops) {
            return Told::As(Written::Open);
        }
        if m.starts_with("mova") || m.starts_with("movu") || m.starts_with("movdq") {
            return match ops.get(1).copied().and_then(vector) {
                Some(from) => Told::Copy(from),
                None => Told::As(Written::Vector),
            };
        }
        // the sign of a number is changed with a mask: it is what it was before
        if ["and", "or", "xor"].iter().any(|p| m.starts_with(p)) {
            return match (
                i.mnemonic.starts_with('v'),
                ops.get(1).copied().and_then(vector),
            ) {
                (true, Some(from)) => Told::Copy(from),
                _ => Told::Nothing,
            };
        }
        let packed = m.ends_with("ps") || m.ends_with("pd");
        Told::As(match precision(m, false) {
            Some(t) if !packed || m.starts_with("cvt") => Written::Scalar(t),
            _ => Written::Vector,
        })
    }

    /// What the first instruction that tells reads `r` as, from instruction `n` of block `k` on.
    fn read(&self, k: usize, n: usize, r: usize) -> Written {
        let mut seen = HashSet::new();
        let mut next = vec![(k, n, bit(r))];
        while let Some((k, n, mut held)) = next.pop() {
            let b = &self.f.blocks[k];
            for n in n..b.insns.len() {
                match self.reads(k, n, &mut held) {
                    Written::Open => {}
                    t => return t,
                }
                if held == 0 {
                    break;
                }
            }
            if held == 0 || !seen.insert(k) {
                continue;
            }
            for (t, s) in self.f.blocks.iter().enumerate() {
                if b.succs.contains(&s.start) {
                    next.push((t, 0, held));
                }
            }
        }
        Written::Open
    }

    fn reads(&self, k: usize, n: usize, held: &mut Set) -> Written {
        let i = &self.f.blocks[k].insns[n];
        if i.flow == Flow::Call || i.flow == Flow::IndirectCall {
            // what is kept in a register over a call says no more than what is read before it
            *held = 0;
            return Written::Open;
        }
        if let Some(lowered) = &self.lowered {
            for &e in lowered[k][n].iter().flat_map(|s| &s.effects) {
                let (reads, dst) = effect_regs(e);
                let read = reads.iter().find(|r| *held & bit(usize::from(r.id)) != 0);
                if let Some(t) = read.and_then(|&r| width_type(r)) {
                    return Written::Scalar(t);
                }
                if let Some(d) = dst {
                    let d = bit(usize::from(d.id));
                    *held &= !d;
                    if matches!(e, Effect::Move(..)) && read.is_some() {
                        *held |= d;
                    }
                }
            }
            return Written::Open;
        }
        let step = x86_step(i, None, &self.starts);
        let read = step.reads & *held != 0;
        if read && let Some(t) = precision(&i.mnemonic, true) {
            return Written::Scalar(t);
        }
        *held &= !step.kills;
        let ops = operand::split(&i.op_str);
        if read && let Some(d) = ops.first().copied().and_then(vector) {
            *held |= bit(d);
        }
        Written::Open
    }
}
