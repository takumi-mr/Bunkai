//! Run LLVM's scalar optimizations on lifted IR.

/// The pass pipeline (new pass manager syntax).
pub const PIPELINE: &str = concat!(
    "function(sroa,early-cse,instcombine<no-verify-fixpoint>,simplifycfg,",
    "sroa,gvn,instcombine<no-verify-fixpoint>,",
    // Prove opaque integer predicates on SSA values before pruning dead edges.
    "sccp,constraint-elimination,simplifycfg,",
    "adce,instcombine<no-verify-fixpoint>,simplifycfg)",
);

/// Optimize an IR module given as text and return it as text.
pub fn optimize(ir: &str) -> Result<String, String> {
    imp::optimize(ir)
}

/// Where the optimization runs: `in-process` or the path of `opt`.
pub fn backend() -> Option<String> {
    imp::backend()
}

#[cfg(any(feature = "llvm", feature = "llvm-static"))]
mod imp {
    use super::PIPELINE;
    use inkwell::OptimizationLevel;
    use inkwell::context::Context;
    use inkwell::memory_buffer::MemoryBuffer;
    use inkwell::passes::PassBuilderOptions;
    use inkwell::targets::{CodeModel, InitializationConfig, RelocMode, Target, TargetTriple};

    pub fn backend() -> Option<String> {
        Some("in-process".into())
    }

    pub fn optimize(ir: &str) -> Result<String, String> {
        let ctx = Context::create();
        let buf = MemoryBuffer::create_from_memory_range_copy(ir.as_bytes(), "lifted");
        let m = ctx.create_module_from_ir(buf).map_err(|e| e.to_string())?;
        m.verify()
            .map_err(|e| format!("lifted IR is invalid: {e}"))?;
        let config = InitializationConfig::default();
        let module_triple = m.get_triple();
        let arch = module_triple
            .as_str()
            .to_str()
            .unwrap_or("")
            .split('-')
            .next();
        let (triple, cpu) = match arch {
            Some("aarch64" | "aarch64_be") => {
                Target::initialize_aarch64(&config);
                (module_triple, "")
            }
            Some("riscv32" | "riscv64") => {
                Target::initialize_riscv(&config);
                (module_triple, "")
            }
            _ => {
                Target::initialize_x86(&config);
                (TargetTriple::create("x86_64-unknown-linux-gnu"), "x86-64")
            }
        };
        let target = Target::from_triple(&triple).map_err(|e| e.to_string())?;
        let tm = target
            .create_target_machine(
                &triple,
                cpu,
                "",
                OptimizationLevel::Default,
                RelocMode::Default,
                CodeModel::Default,
            )
            .ok_or("cannot create target machine")?;
        m.run_passes(PIPELINE, &tm, PassBuilderOptions::create())
            .map_err(|e| e.to_string())?;
        Ok(m.print_to_string().to_string())
    }
}

#[cfg(not(any(feature = "llvm", feature = "llvm-static")))]
mod imp {
    use super::PIPELINE;
    use std::io::Write;
    use std::process::{Command, Stdio};

    fn find() -> Option<String> {
        ["opt-18", "opt", "opt-19", "opt-20", "opt-17"]
            .into_iter()
            .find(|c| {
                Command::new(c)
                    .arg("--version")
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            })
            .map(String::from)
    }

    pub fn backend() -> Option<String> {
        find()
    }

    pub fn optimize(ir: &str) -> Result<String, String> {
        let opt =
            find().ok_or("LLVM `opt` not found: install LLVM or build with `--features llvm`")?;
        let mut c = Command::new(&opt)
            .args(["-S", &format!("-passes={PIPELINE}"), "-o", "-", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{opt}: {e}"))?;
        c.stdin
            .take()
            .unwrap()
            .write_all(ir.as_bytes())
            .map_err(|e| e.to_string())?;
        let o = c.wait_with_output().map_err(|e| e.to_string())?;
        if !o.status.success() {
            return Err(format!("{opt}: {}", String::from_utf8_lossy(&o.stderr)));
        }
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    }
}
