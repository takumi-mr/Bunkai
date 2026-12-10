//! Integer instruction semantics shared by architecture plugins and IR backends.

#[derive(Clone, Copy)]
pub struct Registers {
    pub bits: u32,
    pub names: &'static [&'static str],
    pub sp: u8,
    pub zero: u8,
    /// Integer argument registers, with the return register first.
    pub args: &'static [u8],
    pub clobbered: &'static [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reg {
    pub id: u8,
    pub bits: u32,
}

#[derive(Clone, Copy)]
pub enum Value {
    Reg(Reg),
    Imm(i128),
    Shift(Reg, Binary, u32),
}

#[derive(Clone, Copy)]
pub enum Binary {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
}

#[derive(Clone, Copy)]
pub enum Compare {
    Eq,
    Ne,
    Lt,
    Ge,
    Le,
    Gt,
    Ult,
    Uge,
    Ule,
    Ugt,
}

#[derive(Clone, Copy)]
pub enum Condition {
    Compare(Compare, u32, Value, Value),
    Bit(Reg, u32, bool),
    /// AArch64 condition encoding (EQ through AL/NV).
    Nzcv(u8),
}

#[derive(Clone, Copy)]
pub enum Address {
    Absolute(u64),
    Base(Reg, i64),
    Indexed(Reg, Reg, u32),
}

#[derive(Clone, Copy)]
pub enum Effect {
    Move(Reg, Value),
    Extend(Reg, Value, u32, bool),
    Binary {
        dst: Option<Reg>,
        op: Binary,
        bits: u32,
        a: Value,
        b: Value,
        flags: bool,
        /// RV64 word operations sign-extend their 32-bit result.
        signed: bool,
    },
    MultiplyAdd(Reg, Value, Value, Value, bool),
    Insert(Reg, u16, u32),
    Select(Reg, Condition, Value, Value),
    Load(Reg, Address, u32, bool),
    Store(Value, Address, u32),
}

pub struct Semantics {
    pub effects: Vec<Effect>,
    /// Predicate of a conditional jump, when present.
    pub condition: Option<Condition>,
    /// Register-relative destination for an indirect transfer.
    pub indirect: Option<Address>,
}

impl Semantics {
    pub fn effects(effects: Vec<Effect>) -> Self {
        Self {
            effects,
            condition: None,
            indirect: None,
        }
    }
}
