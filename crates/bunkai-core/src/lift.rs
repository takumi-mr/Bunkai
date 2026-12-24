//! Integer, floating-point, SIMD, and atomic instruction semantics shared by architecture plugins and IR backends.

#[derive(Clone, Copy)]
pub struct Registers {
    pub bits: u32,
    pub names: &'static [&'static str],
    pub sp: u8,
    pub zero: u8,
    /// The first of the registers at the end of `names` that no machine has. They hold what an
    /// instruction computes on the way, when its destination is also one of its operands.
    pub scratch: u8,
    /// First floating-point/SIMD register index in `names` (`u8::MAX` if absent).
    pub vec_base: u8,
    /// Width of each floating-point/SIMD register slot in bits.
    pub vec_bits: u32,
    /// Integer argument registers, with the return register first.
    pub args: &'static [u8],
    /// Floating-point argument registers, with the return register first.
    pub fp_args: &'static [u8],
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
    Extend(Reg, u32, bool, u32),
}

#[derive(Clone, Copy)]
pub enum Binary {
    Add,
    Sub,
    Mul,
    UDiv,
    SDiv,
    URem,
    SRem,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
    Ror,
    Rol,
    SMulH,
    UMulH,
    MulHSU,
    Min,
    Max,
    UMin,
    UMax,
}

#[derive(Clone, Copy)]
pub enum Unary {
    Not,
    Clz,
    Ctz,
    Cls,
    Popcnt,
    Bswap,
    BitReverse,
    Rev16,
    Rev32,
    OrcB,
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
    Extended(Reg, Reg, u32, bool, u32),
}

#[derive(Clone, Copy)]
pub enum FloatOp {
    Add,
    Sub,
    Mul,
    Div,
    Min,
    Max,
    CopySign,
    CopySignNeg,
    CopySignXor,
}

#[derive(Clone, Copy)]
pub enum FloatUnary {
    Neg,
    Abs,
    Sqrt,
    RintN,
    RintZ,
    RintM,
    RintP,
    RintA,
}

#[derive(Clone, Copy)]
pub enum FloatCompare {
    Eq,
    Lt,
    Le,
}

#[derive(Clone, Copy)]
pub enum AtomicOp {
    Xchg,
    Add,
    Sub,
    And,
    Nand,
    AndNot,
    Or,
    Xor,
    Max,
    Min,
    UMax,
    UMin,
}

#[derive(Clone, Copy)]
pub enum Effect {
    Move(Reg, Value),
    Extend(Reg, Value, u32, bool),
    Unary {
        dst: Reg,
        op: Unary,
        bits: u32,
        src: Value,
        signed: bool,
    },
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
    AddWithCarry {
        dst: Reg,
        a: Value,
        b: Value,
        flags: bool,
    },
    MultiplyAdd(Reg, Value, Value, Value, bool),
    Bitfield {
        dst: Reg,
        src: Value,
        src_lsb: u32,
        dst_lsb: u32,
        width: u32,
        signed: bool,
        keep_dst: bool,
    },
    Extract {
        dst: Reg,
        hi: Value,
        lo: Value,
        lsb: u32,
    },
    Insert(Reg, u16, u32),
    Select(Reg, Condition, Value, Value),
    Load(Reg, Address, u32, bool),
    Store(Value, Address, u32),
    FloatBinary {
        dst: Reg,
        op: FloatOp,
        bits: u32,
        a: Value,
        b: Value,
    },
    FloatUnary {
        dst: Reg,
        op: FloatUnary,
        bits: u32,
        src: Value,
    },
    FloatMulAdd {
        dst: Reg,
        bits: u32,
        a: Value,
        b: Value,
        addend: Value,
        neg_mul: bool,
        neg_acc: bool,
    },
    FloatConvert {
        dst: Reg,
        src: Value,
        src_bits: u32,
        dst_bits: u32,
    },
    IntToFloat {
        dst: Reg,
        src: Value,
        src_bits: u32,
        dst_bits: u32,
        signed: bool,
    },
    FloatToInt {
        dst: Reg,
        src: Value,
        src_bits: u32,
        dst_bits: u32,
        signed: bool,
    },
    FloatCompare {
        dst: Reg,
        pred: FloatCompare,
        bits: u32,
        a: Value,
        b: Value,
    },
    FloatCmpFlags {
        bits: u32,
        a: Value,
        b: Value,
    },
    SimdDup {
        dst: Reg,
        lane_bits: u32,
        lanes: u32,
        src: Value,
    },
    SimdExtractLane {
        dst: Reg,
        src: Reg,
        lane_bits: u32,
        lane: u32,
        signed: bool,
    },
    SimdInsertLane {
        dst: Reg,
        lane_bits: u32,
        lane: u32,
        src: Value,
    },
    SimdBinary {
        dst: Reg,
        op: Binary,
        lane_bits: u32,
        lanes: u32,
        a: Reg,
        b: Value,
    },
    SimdFloatBinary {
        dst: Reg,
        op: FloatOp,
        lane_bits: u32,
        lanes: u32,
        a: Reg,
        b: Reg,
    },
    SimdCountBits {
        dst: Reg,
        lanes: u32,
        src: Reg,
    },
    SimdAddAcross {
        dst: Reg,
        lane_bits: u32,
        lanes: u32,
        src: Reg,
        widen_bits: u32,
    },
    AtomicLoad {
        dst: Reg,
        addr: Address,
        bits: u32,
        signed: bool,
    },
    AtomicStore {
        status: Option<Reg>,
        val: Value,
        addr: Address,
        bits: u32,
    },
    AtomicRmw {
        dst: Option<Reg>,
        op: AtomicOp,
        val: Value,
        addr: Address,
        bits: u32,
        signed: bool,
    },
    AtomicCas {
        expected_dst: Reg,
        desired: Value,
        addr: Address,
        bits: u32,
    },
    Fence,
    /// `ccmp` / `ccmn` / `fccmp`: the flags of a comparison if `cond` holds, else `nzcv`.
    CondCompare {
        cond: Condition,
        kind: CompareKind,
        bits: u32,
        a: Value,
        b: Value,
        /// N, Z, C and V from bit 3 down to bit 0.
        nzcv: u8,
    },
    /// An operation without an operator in the IR (a system register, a memory tag), as a call
    /// of a function with this name. An immediate is passed as 32 bits.
    Call {
        dst: Option<Reg>,
        name: Name,
        args: [Option<Value>; 3],
        touches: Touches,
    },
}

/// What an [`Effect::Call`] depends on and changes besides its arguments and result.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Touches {
    Nothing,
    /// State of the processor that no other effect sees (`fpsr`).
    Processor,
    Memory,
}

#[derive(Clone, Copy)]
pub enum CompareKind {
    Sub,
    Add,
    Float,
}

/// A short function name (an [`Effect`] is `Copy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Name([u8; 32]);

impl Name {
    /// `None` if the name is too long.
    pub fn new(name: &str) -> Option<Self> {
        let mut bytes = [0; 32];
        bytes
            .get_mut(..name.len())?
            .copy_from_slice(name.as_bytes());
        Some(Self(bytes))
    }

    pub fn as_str(&self) -> &str {
        let len = self.0.iter().position(|&b| b == 0).unwrap_or(self.0.len());
        std::str::from_utf8(&self.0[..len]).unwrap_or("")
    }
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
