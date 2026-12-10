//! Recover structures from the way pointers are used.
//!
//! A variable that is dereferenced at several constant offsets (`*(p + 8)`,
//! `*(p + 0x10)`) most likely points to a structure. Such a variable gets a
//! synthesized `struct` type and its accesses become `p->field_8`. Only what one
//! function does with the pointer is known, so the fields are those it touches.
//!
//! The pass is conservative: anything that looks like an array (a variable
//! index, a run of bytes or words) or contradicts a layout (two widths at one
//! offset, overlapping or misaligned fields) leaves the code as it was.
//!
//! It runs last, after the language idioms, which expect plain offsets.

use crate::ast::{BinOp, Expr, Function, Stmt, Struct, Ty};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Offsets beyond this are more likely addresses than field offsets.
const MAX_OFFSET: i128 = 0x1000;

/// Offset -> (width in bits, is any read of it signed).
type Layout = BTreeMap<u64, (u32, Option<bool>)>;

/// `v`, `v + k`: the variable and the constant offset an address is made of.
fn split(e: &Expr) -> Option<(&str, i128)> {
    match e {
        Expr::Var(v) => Some((v, 0)),
        Expr::Bin(BinOp::Add, a, b) | Expr::PtrAdd(a, b) => match (&**a, &**b) {
            (Expr::Var(v), Expr::Int(k)) => Some((v, *k)),
            _ => None,
        },
        _ => None,
    }
}

/// The variable, offset and declared type of the field an address points to.
type Found<'a> = dyn Fn(&Expr) -> Option<(String, u64, Ty)> + 'a;

/// What the function does with its pointer-sized variables.
#[derive(Default)]
struct Uses {
    /// variable -> the group it belongs to (variables copied into each other share one)
    group: HashMap<String, usize>,
    parent: Vec<usize>,
    /// (variable, offset, width, signedness of a read)
    accesses: Vec<(String, i128, u32, Option<bool>)>,
    /// variables that are indexed or computed with, so no structure pointers
    other: HashSet<String>,
}

impl Uses {
    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            self.parent[x] = self.parent[self.parent[x]];
            x = self.parent[x];
        }
        x
    }

    fn root(&mut self, v: &str) -> Option<usize> {
        let x = *self.group.get(v)?;
        Some(self.find(x))
    }

    fn access(&mut self, ptr: &Expr, bits: u32, signed: Option<bool>) {
        if let Some((v, k)) = split(ptr)
            && self.group.contains_key(v)
        {
            self.accesses.push((v.to_string(), k, bits, signed));
        }
    }

    fn expr(&mut self, e: &Expr) {
        let mut found = vec![];
        e.walk(&mut |x| found.push(x.clone()));
        for x in found {
            match &x {
                Expr::Deref { ty, signed, ptr } => self.access(ptr, ty.bits(), Some(*signed)),
                Expr::Bin(op, a, b) => {
                    let constant_offset = matches!(op, BinOp::Add | BinOp::Sub)
                        && matches!((&**a, &**b), (Expr::Var(_), Expr::Int(_)));
                    let arithmetic = matches!(
                        op,
                        BinOp::Add
                            | BinOp::Sub
                            | BinOp::Mul
                            | BinOp::SDiv
                            | BinOp::UDiv
                            | BinOp::And
                            | BinOp::Or
                            | BinOp::Xor
                            | BinOp::Shl
                    );
                    if arithmetic && !constant_offset {
                        self.computed(a);
                        self.computed(b);
                    }
                }
                Expr::PtrAdd(a, b) if !matches!(**b, Expr::Int(_)) => self.computed(a),
                Expr::Index(a, _) => self.computed(a),
                _ => {}
            }
        }
    }

    fn computed(&mut self, e: &Expr) {
        match e {
            Expr::Var(v) => {
                self.other.insert(v.clone());
            }
            Expr::Cast { e, .. } => self.computed(e),
            _ => {}
        }
    }
}

/// The layout the accesses of a group agree on, if they describe a structure.
fn layout(accesses: &[(i128, u32, Option<bool>)]) -> Option<Layout> {
    let mut fields = Layout::new();
    for &(offset, bits, signed) in accesses {
        let bytes = i128::from(bits / 8);
        if !matches!(bits, 8 | 16 | 32 | 64)
            || !(0..MAX_OFFSET).contains(&offset)
            || offset % bytes != 0
        {
            return None;
        }
        let f = fields.entry(offset as u64).or_insert((bits, None));
        if f.0 != bits {
            return None;
        }
        if let Some(s) = signed {
            f.1 = Some(f.1.unwrap_or(false) | s);
        }
    }
    let mut end = 0;
    for (&offset, &(bits, _)) in &fields {
        if offset < end {
            return None;
        }
        end = offset + u64::from(bits / 8);
    }
    // a few characters of a string are no structure
    let first = fields.values().next()?.0;
    let text = first <= 16 && fields.values().all(|f| f.0 == first);
    // settle the signedness, so that structures that read alike compare equal
    for f in fields.values_mut() {
        f.1 = Some(f.1.unwrap_or(f.0 > 8));
    }
    (fields.len() >= 2 && !text).then_some(fields)
}

fn field_type((bits, signed): (u32, Option<bool>)) -> Ty {
    if signed.unwrap_or(bits > 8) {
        Ty::Int(bits)
    } else {
        Ty::UInt(bits)
    }
}

/// Give the structure pointers of `f` a type, and name the fields they reach.
/// `pointer` is the width of an address in bits.
pub fn recover(f: &mut Function, pointer: u32) {
    let mut uses = Uses::default();
    for (n, t) in f.params.iter().chain(&f.locals) {
        if matches!(t, Ty::Ptr) || matches!(t, Ty::Int(b) | Ty::UInt(b) if *b == pointer) {
            uses.group.insert(n.clone(), uses.parent.len());
            uses.parent.push(uses.parent.len());
        }
    }
    let mut statements = vec![];
    for s in &f.body {
        s.walk(&mut |x| statements.push(x.clone()));
    }
    for s in &statements {
        if let Stmt::Store { ty, ptr, .. } = s {
            uses.access(ptr, ty.bits(), None);
        }
        s.each_expr_shallow(&mut |e| uses.expr(e));
    }
    // A copy joins two variables only if one of them is dereferenced itself: a chain of
    // plain copies (a merged result) often brings unrelated pointers together.
    let dereferenced: HashSet<String> = uses.accesses.iter().map(|a| a.0.clone()).collect();
    for s in &statements {
        if let Stmt::Assign(a, Expr::Var(b)) = s
            && (dereferenced.contains(a) || dereferenced.contains(b))
            && let (Some(x), Some(y)) = (uses.root(a), uses.root(b))
        {
            uses.parent[x] = y;
        }
    }

    let mut accesses: HashMap<usize, Vec<(i128, u32, Option<bool>)>> = HashMap::new();
    for (v, offset, bits, signed) in std::mem::take(&mut uses.accesses) {
        if let Some(r) = uses.root(&v) {
            accesses.entry(r).or_default().push((offset, bits, signed));
        }
    }
    for v in std::mem::take(&mut uses.other) {
        if let Some(r) = uses.root(&v) {
            accesses.remove(&r);
        }
    }

    // name the structures in the order their variables are declared
    let mut named: HashMap<usize, usize> = HashMap::new();
    let mut structs: Vec<Layout> = vec![];
    let mut of_var: HashMap<String, usize> = HashMap::new();
    for (n, _) in f.params.iter().chain(&f.locals) {
        let Some(r) = uses.root(n) else { continue };
        let Some(l) = accesses.get(&r).and_then(|a| layout(a)) else {
            continue;
        };
        let k = *named.entry(r).or_insert_with(|| {
            // two pointers used alike point to the same kind of thing
            structs.iter().position(|s| *s == l).unwrap_or_else(|| {
                structs.push(l);
                structs.len() - 1
            })
        });
        of_var.insert(n.clone(), k);
    }
    if structs.is_empty() {
        return;
    }
    let pointer_to = |k: usize| Ty::Other(format!("struct s{} *", k + 1));

    // a pointer-sized field that holds one of these pointers points to that structure
    let mut links: HashMap<(usize, u64), usize> = HashMap::new();
    for s in &statements {
        let (field, value) = match s {
            Stmt::Store {
                ptr,
                val: Expr::Var(v),
                ..
            } => (split(ptr), of_var.get(v)),
            Stmt::Assign(v, Expr::Deref { ptr, .. }) => (split(ptr), of_var.get(v)),
            _ => continue,
        };
        if let Some((base, offset)) = field
            && let (Some(&owner), Some(&target)) = (of_var.get(base), value)
            && structs[owner]
                .get(&(offset as u64))
                .is_some_and(|f| f.0 == pointer)
        {
            links.insert((owner, offset as u64), target);
        }
    }

    for (n, t) in f.params.iter_mut().chain(&mut f.locals) {
        if let Some(&k) = of_var.get(n) {
            *t = pointer_to(k);
        }
    }
    let field = |ptr: &Expr| {
        let (v, offset) = split(ptr)?;
        let k = *of_var.get(v)?;
        let spec = *structs[k].get(&u64::try_from(offset).ok()?)?;
        Some((v.to_string(), offset as u64, field_type(spec)))
    };
    let rewrite = |e: &mut Expr| match e {
        Expr::Deref { ty, signed, ptr } => {
            if let Some((v, offset, declared)) = field(ptr) {
                let (bits, signed) = (ty.bits(), *signed);
                **ptr = Expr::Field(Box::new(Expr::Var(v)), offset);
                // a read that extends differently from the others says so
                if bits < pointer && signed != matches!(declared, Ty::Int(_)) {
                    *e = Expr::Cast {
                        ty: Ty::Int(bits),
                        signed,
                        e: Box::new(e.clone()),
                    };
                }
            }
        }
        // `p + 8` outside an access: the address of a field, or arithmetic in bytes
        Expr::Bin(op @ (BinOp::Add | BinOp::Sub), a, b) => {
            let Expr::Var(v) = &**a else { return };
            if !of_var.contains_key(v) {
                return;
            }
            if *op == BinOp::Add
                && let Expr::Int(k) = **b
                && k != 0
                && let Some((v, offset, _)) = field(&Expr::Bin(*op, a.clone(), b.clone()))
            {
                *e = Expr::Field(Box::new(Expr::Var(v)), offset);
            } else {
                **a = Expr::Cast {
                    ty: Ty::Other("char *".into()),
                    signed: true,
                    e: a.clone(),
                };
            }
        }
        _ => {}
    };
    // stores first need their address, which is not wrapped in a `Deref`
    fn stores(body: &mut [Stmt], field: &Found<'_>) {
        for s in body {
            if let Stmt::Store { ptr, .. } = s
                && let Some((v, offset, _)) = field(ptr)
            {
                *ptr = Expr::Field(Box::new(Expr::Var(v)), offset);
            }
            for b in s.blocks_mut() {
                stores(b, field);
            }
        }
    }
    stores(&mut f.body, &field);
    for s in &mut f.body {
        s.each_expr_mut(&mut |e| e.walk_mut(&mut |x| rewrite(x)));
    }

    f.structs = structs
        .iter()
        .enumerate()
        .map(|(k, l)| Struct {
            name: format!("s{}", k + 1),
            fields: l
                .iter()
                .map(|(&offset, &spec)| {
                    let ty = links
                        .get(&(k, offset))
                        .map_or_else(|| field_type(spec), |&t| pointer_to(t));
                    (offset, ty)
                })
                .collect(),
        })
        .collect();
}
