//! JVM bytecode.
//!
//! The instructions refer to their class's constant pool and switch padding is
//! relative to the method start, so decoding needs [`JvmImage`], which the Java
//! loader builds next to the memory image. References are shown as addresses in
//! that image, like native code, so names and cross references work as usual.

use crate::disasm::{Flow, Insn};
use crate::loader::{Arch, Binary};
use crate::plugin::{ArchPlugin, CodeDecoder, PluginInfo, PluginKind};
use std::collections::HashMap;

/// What a constant pool entry stands for in the image.
#[derive(Debug, Clone, Default)]
pub struct Constant {
    /// printed when the constant has no address (numbers, `invokedynamic` names)
    pub text: String,
    pub addr: Option<u64>,
    /// what the instruction refers to without calling it: the method an
    /// `invokedynamic` hands to the lambda factory
    pub reference: Option<u64>,
    pub value: Value,
}

/// A constant pool entry as the class file states it (names are internal ones, `java/lang/String`).
#[derive(Debug, Clone, Default)]
pub enum Value {
    #[default]
    Other,
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    String(String),
    Class(String),
    Field(Member),
    Method(Member),
    /// the call site of an `invokedynamic`
    Dynamic {
        name: String,
        descriptor: String,
        bootstrap: Option<Bootstrap>,
    },
}

#[derive(Debug, Clone)]
pub struct Member {
    pub class: String,
    pub name: String,
    pub descriptor: String,
}

/// The method that links a call site, and its static arguments.
#[derive(Debug, Clone)]
pub struct Bootstrap {
    pub method: Member,
    pub args: Vec<BootstrapArg>,
}

#[derive(Debug, Clone)]
pub enum BootstrapArg {
    String(String),
    /// a method handle, and whether it makes an object (`Foo::new`)
    Handle(Member, bool),
    Other,
}

/// A local variable as compilers with debug information (`javac -g`) record it.
#[derive(Debug, Clone)]
pub struct Local {
    /// the part of the method (offsets of the code) the name is valid in
    pub start: u16,
    pub length: u16,
    pub slot: u16,
    pub name: String,
    pub descriptor: String,
}

#[derive(Debug, Clone)]
pub struct Method {
    pub start: u64,
    pub end: u64,
    /// index into [`JvmImage::pools`]
    pub pool: usize,
    pub class: String,
    pub super_class: Option<String>,
    pub name: String,
    pub descriptor: String,
    /// access flags
    pub flags: u16,
    pub locals: Vec<Local>,
    /// MethodParameters in descriptor order, with unnamed entries preserved.
    pub parameter_names: Vec<Option<String>>,
    /// Declared exceptions in JVM internal name form.
    pub exceptions: Vec<String>,
}

#[derive(Debug, Default)]
pub struct JvmImage {
    /// sorted by address
    pub methods: Vec<Method>,
    /// per class: constant pool index -> constant
    pub pools: Vec<HashMap<u16, Constant>>,
}

impl JvmImage {
    /// The method whose code contains `addr`.
    pub fn method_at(&self, addr: u64) -> Option<&Method> {
        let i = self.methods.partition_point(|m| m.start <= addr);
        self.methods[..i].last().filter(|m| addr < m.end)
    }
}

#[derive(Clone, Copy)]
enum Operands {
    None,
    Byte,
    Short,
    /// local variable index
    Local,
    Iinc,
    /// constant pool index, one byte (`ldc`)
    Pool1,
    Pool,
    /// `invokeinterface`: pool index, count, zero
    Interface,
    /// `invokedynamic`: pool index, two zeros
    Dynamic,
    ArrayType,
    MultiArray,
    Branch,
    BranchWide,
    TableSwitch,
    LookupSwitch,
    Wide,
}

fn opcode(op: u8) -> Option<(&'static str, Operands)> {
    use Operands as O;
    /// opcodes without operands, from 0x00
    const PLAIN: [&str; 16] = [
        "nop",
        "aconst_null",
        "iconst_m1",
        "iconst_0",
        "iconst_1",
        "iconst_2",
        "iconst_3",
        "iconst_4",
        "iconst_5",
        "lconst_0",
        "lconst_1",
        "fconst_0",
        "fconst_1",
        "fconst_2",
        "dconst_0",
        "dconst_1",
    ];
    /// 0x1a..=0x35: loads of fixed locals and array elements
    const LOADS: [&str; 28] = [
        "iload_0", "iload_1", "iload_2", "iload_3", "lload_0", "lload_1", "lload_2", "lload_3",
        "fload_0", "fload_1", "fload_2", "fload_3", "dload_0", "dload_1", "dload_2", "dload_3",
        "aload_0", "aload_1", "aload_2", "aload_3", "iaload", "laload", "faload", "daload",
        "aaload", "baload", "caload", "saload",
    ];
    /// 0x3b..=0x98: stores, stack, arithmetic, conversions, comparisons
    const MIDDLE: [&str; 94] = [
        "istore_0", "istore_1", "istore_2", "istore_3", "lstore_0", "lstore_1", "lstore_2",
        "lstore_3", "fstore_0", "fstore_1", "fstore_2", "fstore_3", "dstore_0", "dstore_1",
        "dstore_2", "dstore_3", "astore_0", "astore_1", "astore_2", "astore_3", "iastore",
        "lastore", "fastore", "dastore", "aastore", "bastore", "castore", "sastore", "pop", "pop2",
        "dup", "dup_x1", "dup_x2", "dup2", "dup2_x1", "dup2_x2", "swap", "iadd", "ladd", "fadd",
        "dadd", "isub", "lsub", "fsub", "dsub", "imul", "lmul", "fmul", "dmul", "idiv", "ldiv",
        "fdiv", "ddiv", "irem", "lrem", "frem", "drem", "ineg", "lneg", "fneg", "dneg", "ishl",
        "lshl", "ishr", "lshr", "iushr", "lushr", "iand", "land", "ior", "lor", "ixor", "lxor",
        "iinc", "i2l", "i2f", "i2d", "l2i", "l2f", "l2d", "f2i", "f2l", "f2d", "d2i", "d2l", "d2f",
        "i2b", "i2c", "i2s", "lcmp", "fcmpl", "fcmpg", "dcmpl", "dcmpg",
    ];
    /// 0x99..=0xa8
    const BRANCHES: [&str; 16] = [
        "ifeq",
        "ifne",
        "iflt",
        "ifge",
        "ifgt",
        "ifle",
        "if_icmpeq",
        "if_icmpne",
        "if_icmplt",
        "if_icmpge",
        "if_icmpgt",
        "if_icmple",
        "if_acmpeq",
        "if_acmpne",
        "goto",
        "jsr",
    ];
    Some(match op {
        0x00..=0x0f => (PLAIN[usize::from(op)], O::None),
        0x10 => ("bipush", O::Byte),
        0x11 => ("sipush", O::Short),
        0x12 => ("ldc", O::Pool1),
        0x13 => ("ldc_w", O::Pool),
        0x14 => ("ldc2_w", O::Pool),
        0x15 => ("iload", O::Local),
        0x16 => ("lload", O::Local),
        0x17 => ("fload", O::Local),
        0x18 => ("dload", O::Local),
        0x19 => ("aload", O::Local),
        0x1a..=0x35 => (LOADS[usize::from(op - 0x1a)], O::None),
        0x36 => ("istore", O::Local),
        0x37 => ("lstore", O::Local),
        0x38 => ("fstore", O::Local),
        0x39 => ("dstore", O::Local),
        0x3a => ("astore", O::Local),
        0x84 => ("iinc", O::Iinc),
        0x3b..=0x98 => (MIDDLE[usize::from(op - 0x3b)], O::None),
        0x99..=0xa8 => (BRANCHES[usize::from(op - 0x99)], O::Branch),
        0xa9 => ("ret", O::Local),
        0xaa => ("tableswitch", O::TableSwitch),
        0xab => ("lookupswitch", O::LookupSwitch),
        0xac => ("ireturn", O::None),
        0xad => ("lreturn", O::None),
        0xae => ("freturn", O::None),
        0xaf => ("dreturn", O::None),
        0xb0 => ("areturn", O::None),
        0xb1 => ("return", O::None),
        0xb2 => ("getstatic", O::Pool),
        0xb3 => ("putstatic", O::Pool),
        0xb4 => ("getfield", O::Pool),
        0xb5 => ("putfield", O::Pool),
        0xb6 => ("invokevirtual", O::Pool),
        0xb7 => ("invokespecial", O::Pool),
        0xb8 => ("invokestatic", O::Pool),
        0xb9 => ("invokeinterface", O::Interface),
        0xba => ("invokedynamic", O::Dynamic),
        0xbb => ("new", O::Pool),
        0xbc => ("newarray", O::ArrayType),
        0xbd => ("anewarray", O::Pool),
        0xbe => ("arraylength", O::None),
        0xbf => ("athrow", O::None),
        0xc0 => ("checkcast", O::Pool),
        0xc1 => ("instanceof", O::Pool),
        0xc2 => ("monitorenter", O::None),
        0xc3 => ("monitorexit", O::None),
        0xc4 => ("wide", O::Wide),
        0xc5 => ("multianewarray", O::MultiArray),
        0xc6 => ("ifnull", O::Branch),
        0xc7 => ("ifnonnull", O::Branch),
        0xc8 => ("goto_w", O::BranchWide),
        0xc9 => ("jsr_w", O::BranchWide),
        _ => return None,
    })
}

fn flow(op: u8) -> Flow {
    match op {
        0xa7 | 0xc8 => Flow::Jump,
        // `jsr` comes back to the next instruction
        0x99..=0xa6 | 0xa8 | 0xc6 | 0xc7 | 0xc9 => Flow::CondJump,
        0xa9..=0xab => Flow::IndirectJump,
        0xac..=0xb1 => Flow::Ret,
        0xb6..=0xb9 => Flow::Call,
        0xba => Flow::IndirectCall,
        0xbf => Flow::Halt,
        _ => Flow::Seq,
    }
}

fn u16_at(code: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(code.get(at..at + 2)?.try_into().ok()?))
}

fn i32_at(code: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_be_bytes(code.get(at..at + 4)?.try_into().ok()?))
}

/// The cases of a `tableswitch` / `lookupswitch` at the start of `code`.
pub struct Switch {
    /// (value, target), in the order of the table
    pub cases: Vec<(i64, u64)>,
    pub default: u64,
    pub size: usize,
}

pub fn switch(code: &[u8], addr: u64, method_start: u64) -> Option<Switch> {
    let relative = |offset: i32| addr.checked_add_signed(i64::from(offset));
    // the table is aligned to four bytes from the start of the method
    let mut at = 1 + (3 - (addr.checked_sub(method_start)? % 4) as usize);
    let default = relative(i32_at(code, at)?)?;
    at += 4;
    let mut cases = vec![];
    if *code.first()? == 0xaa {
        let (low, high) = (i32_at(code, at)?, i32_at(code, at + 4)?);
        at += 8;
        let count = i64::from(high) - i64::from(low) + 1;
        // every entry takes four bytes of the method
        if count < 0 || count > code.len() as i64 / 4 {
            return None;
        }
        for k in 0..count {
            cases.push((i64::from(low) + k, relative(i32_at(code, at)?)?));
            at += 4;
        }
    } else {
        let count = i32_at(code, at)?;
        at += 4;
        if count < 0 || count as usize > code.len() / 8 {
            return None;
        }
        for _ in 0..count {
            let key = i64::from(i32_at(code, at)?);
            cases.push((key, relative(i32_at(code, at + 4)?)?));
            at += 8;
        }
    }
    Some(Switch {
        cases,
        default,
        size: at,
    })
}

/// Decode the instruction at the start of `code`, which ends where the method ends.
fn decode(image: &JvmImage, method: &Method, code: &[u8], addr: u64) -> Option<Insn> {
    let op = *code.first()?;
    let (name, operands) = opcode(op)?;
    let pool = image.pools.get(method.pool)?;
    let constant = |index: u16| pool.get(&index);
    let relative = |offset: i32| addr.checked_add_signed(i64::from(offset));
    let shown = |index: u16| match constant(index) {
        Some(Constant { addr: Some(a), .. }) => format!("0x{a:x}"),
        Some(c) => c.text.clone(),
        None => format!("#{index}"),
    };
    let mut flow = flow(op);
    let (mut target, mut mem_ref, mut targets) = (None, None, vec![]);
    let mut text = String::new();
    let mut size = 1;
    let mut mnemonic = name.to_string();
    match operands {
        Operands::None => {}
        Operands::Byte => {
            text = (*code.get(1)? as i8).to_string();
            size = 2;
        }
        Operands::Short => {
            text = (u16_at(code, 1)? as i16).to_string();
            size = 3;
        }
        Operands::Local => {
            text = code.get(1)?.to_string();
            size = 2;
        }
        Operands::Iinc => {
            text = format!("{}, {}", code.get(1)?, *code.get(2)? as i8);
            size = 3;
        }
        Operands::ArrayType => {
            let kind = match code.get(1)? {
                4 => "boolean",
                5 => "char",
                6 => "float",
                7 => "double",
                8 => "byte",
                9 => "short",
                10 => "int",
                11 => "long",
                _ => return None,
            };
            text = kind.into();
            size = 2;
        }
        Operands::Pool1
        | Operands::Pool
        | Operands::Interface
        | Operands::Dynamic
        | Operands::MultiArray => {
            let (index, n) = match operands {
                Operands::Pool1 => (u16::from(*code.get(1)?), 2),
                Operands::Pool => (u16_at(code, 1)?, 3),
                Operands::MultiArray => (u16_at(code, 1)?, 4),
                _ => (u16_at(code, 1)?, 5),
            };
            size = n;
            text = shown(index);
            let address = constant(index).and_then(|c| c.addr);
            mem_ref = constant(index).and_then(|c| c.reference);
            if flow == Flow::Call {
                target = address;
                if target.is_none() {
                    flow = Flow::IndirectCall;
                }
            } else if address.is_some() {
                mem_ref = address;
            }
            if matches!(operands, Operands::MultiArray) {
                text = format!("{text}, {}", code.get(3)?);
            }
        }
        Operands::Branch => {
            target = relative(i32::from(u16_at(code, 1)? as i16));
            size = 3;
        }
        Operands::BranchWide => {
            target = relative(i32_at(code, 1)?);
            size = 5;
        }
        Operands::TableSwitch | Operands::LookupSwitch => {
            let Switch {
                cases,
                default,
                size: n,
            } = switch(code, addr, method.start)?;
            size = n;
            let mut parts: Vec<String> =
                cases.iter().map(|(k, t)| format!("{k}: 0x{t:x}")).collect();
            parts.push(format!("default: 0x{default:x}"));
            text = format!("{{{}}}", parts.join(", "));
            targets = cases.iter().map(|c| c.1).chain([default]).collect();
            targets.sort_unstable();
            targets.dedup();
        }
        Operands::Wide => {
            let inner = *code.get(1)?;
            let (inner_name, inner_kind) = opcode(inner)?;
            let index = u16_at(code, 2)?;
            match inner_kind {
                Operands::Local => {
                    text = index.to_string();
                    size = 4;
                }
                Operands::Iinc => {
                    text = format!("{index}, {}", u16_at(code, 4)? as i16);
                    size = 6;
                }
                _ => return None,
            }
            mnemonic = format!("wide {inner_name}");
            if inner == 0xa9 {
                flow = Flow::IndirectJump;
            }
        }
    }
    if matches!(operands, Operands::Branch | Operands::BranchWide) {
        text = format!("0x{:x}", target?);
    }
    Some(Insn {
        addr,
        size: size as u32,
        bytes: code.get(..size)?.to_vec(),
        mnemonic,
        op_str: text,
        flow,
        target,
        mem_ref,
        targets,
    })
}

struct Decoder;

impl CodeDecoder for Decoder {
    fn decode(&self, bin: &Binary, code: &[u8], addr: u64) -> Option<Insn> {
        let image = bin.jvm.as_deref()?;
        let method = image.method_at(addr)?;
        let rest = usize::try_from(method.end - addr).ok()?;
        decode(image, method, &code[..rest.min(code.len())], addr)
    }
    fn align(&self, _bin: &Binary, _addr: u64) -> u64 {
        1
    }
}

pub struct JvmPlugin;

impl ArchPlugin for JvmPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::builtin(PluginKind::Arch, "jvm", "Java Virtual Machine bytecode")
    }
    fn supports(&self, arch: Arch) -> bool {
        arch == Arch::Jvm
    }
    fn decoder(&self, bin: &Binary) -> Result<Box<dyn CodeDecoder>, String> {
        if bin.jvm.is_none() {
            return Err("JVM bytecode can only be read from a class or jar file".into());
        }
        Ok(Box::new(Decoder))
    }
}
