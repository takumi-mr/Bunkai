//! Wasmtime Component Model adapter for CLI architecture plugins.

use anyhow::{Context, Result, anyhow, ensure};
use bunkai_core::{
    Arch, ArchPlugin, Binary, CodeDecoder, Endian, Flow, Insn, PluginInfo, PluginKind,
    PluginRegistry,
};
use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use wasmtime::component::{Component, Linker};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder};

wasmtime::component::bindgen!({
    path: "../../wit",
    world: "architecture-plugin",
});

use exports::bunkai::plugin::decoder::{self, Architecture};

const MAX_COMPONENT_BYTES: u64 = 8 * 1024 * 1024;
const MAX_GUEST_MEMORY: usize = 8 * 1024 * 1024;
const FUEL_PER_CALL: u64 = 1_000_000;
const WINDOW_BYTES: usize = 1024;

pub fn registry() -> Result<PluginRegistry> {
    let override_dir = std::env::var_os("BUNKAI_PLUGIN_DIR").map(PathBuf::from);
    let dir = override_dir
        .clone()
        .or_else(|| std::env::home_dir().map(|home| home.join(".bunkai").join("plugins")));
    let mut registry = PluginRegistry::builtin();
    let Some(dir) = dir else { return Ok(registry) };
    let read = match fs::read_dir(&dir) {
        Ok(read) => read,
        Err(error) if override_dir.is_none() && error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(registry);
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", dir.display())),
    };
    let mut paths = Vec::new();
    for entry in read {
        let entry = entry.with_context(|| format!("reading {}", dir.display()))?;
        if entry.path().extension() == Some(OsStr::new("wasm")) && entry.file_type()?.is_file() {
            paths.push(entry.path());
        }
    }
    paths.sort();
    if paths.is_empty() {
        return Ok(registry);
    }
    let engine = wasm(Engine::new(Config::new().consume_fuel(true)))?;
    for path in paths {
        let plugin = load(&engine, &path).with_context(|| format!("loading {}", path.display()))?;
        ensure!(
            registry.arch_plugin(plugin.arch).is_none(),
            "duplicate architecture {} in {}",
            plugin.arch,
            path.display()
        );
        registry.add_arch(plugin);
    }
    Ok(registry)
}

fn load(engine: &Engine, path: &Path) -> Result<WasmArchitecture> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_COMPONENT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_COMPONENT_BYTES,
        "component exceeds 8 MiB"
    );
    let component = wasm(Component::from_binary(engine, &bytes))?;
    let mut instance = Instance::new(&component)?;
    let Architecture {
        id,
        description,
        address_bits,
        alignment,
    } = wasm(
        instance
            .bindings
            .bunkai_plugin_decoder()
            .call_describe(&mut instance.store),
    )?;
    let Some(arch @ Arch::External(_)) = Arch::parse(&id) else {
        return Err(anyhow!("invalid external architecture ID {id:?}"));
    };
    ensure!(
        (8..=64).contains(&address_bits) && address_bits.is_multiple_of(8),
        "address width must be a multiple of 8 between 8 and 64 bits"
    );
    ensure!(
        alignment.is_power_of_two(),
        "alignment must be a nonzero power of two"
    );
    ensure!(
        valid_text(&description, 256),
        "invalid architecture description"
    );
    Ok(WasmArchitecture {
        arch,
        description,
        address_bits,
        alignment,
        component,
    })
}

fn wasm<T>(result: wasmtime::Result<T>) -> Result<T> {
    result.map_err(|error| anyhow!("{error:#}"))
}

struct WasmArchitecture {
    arch: Arch,
    description: String,
    address_bits: u8,
    alignment: u8,
    component: Component,
}

impl ArchPlugin for WasmArchitecture {
    fn info(&self) -> PluginInfo {
        PluginInfo {
            name: self.arch.to_string(),
            kind: PluginKind::Arch,
            description: self.description.clone(),
            builtin: false,
        }
    }

    fn supports(&self, arch: Arch) -> bool {
        self.arch == arch
    }

    fn raw_address_bits(&self, _arch: Arch) -> Option<u32> {
        Some(u32::from(self.address_bits))
    }

    fn decoder(&self, bin: &Binary) -> Result<Box<dyn CodeDecoder>, String> {
        let instance = Instance::new(&self.component)
            .map_err(|error| format!("initializing {}: {error:#}", self.arch))?;
        Ok(Box::new(WasmDecoder {
            arch: self.arch,
            alignment: self.alignment,
            big_endian: bin.info.endian == Endian::Big,
            state: RefCell::new(DecodeState {
                instance,
                cache: HashMap::new(),
            }),
        }))
    }
}

struct Instance {
    bindings: ArchitecturePlugin,
    store: Store<StoreLimits>,
}

impl Instance {
    fn new(component: &Component) -> Result<Self> {
        let engine = component.engine();
        let limits = StoreLimitsBuilder::new()
            .memory_size(MAX_GUEST_MEMORY)
            .memories(4)
            .instances(8)
            .tables(8)
            .table_elements(10_000)
            .build();
        let mut store = Store::new(engine, limits);
        store.limiter(|limits| limits);
        wasm(store.set_fuel(FUEL_PER_CALL))?;
        // An empty linker does not provide WASI or any other host capability.
        let linker = Linker::new(engine);
        let bindings = wasm(ArchitecturePlugin::instantiate(
            &mut store, component, &linker,
        ))?;
        wasm(store.set_fuel(FUEL_PER_CALL))?;
        Ok(Self { bindings, store })
    }

    fn decode(
        &mut self,
        addr: u64,
        big_endian: bool,
        bytes: &[u8],
    ) -> Result<decoder::DecodedWindow> {
        wasm(self.store.set_fuel(FUEL_PER_CALL))?;
        wasm(self.bindings.bunkai_plugin_decoder().call_decode(
            &mut self.store,
            addr,
            big_endian,
            bytes,
        ))
    }
}

struct WasmDecoder {
    arch: Arch,
    alignment: u8,
    big_endian: bool,
    state: RefCell<DecodeState>,
}

struct DecodeState {
    instance: Instance,
    cache: HashMap<u64, Insn>,
}

impl CodeDecoder for WasmDecoder {
    fn decode(&self, bin: &Binary, code: &[u8], addr: u64) -> Option<Insn> {
        self.try_decode(bin, code, addr).ok().flatten()
    }

    fn try_decode(&self, _bin: &Binary, code: &[u8], addr: u64) -> Result<Option<Insn>, String> {
        self.decode_window(code, addr)
            .map_err(|error| format!("{} decoder at {addr:#x}: {error:#}", self.arch))
    }

    fn align(&self, _bin: &Binary, _addr: u64) -> u64 {
        u64::from(self.alignment)
    }
}

impl WasmDecoder {
    fn decode_window(&self, code: &[u8], addr: u64) -> Result<Option<Insn>> {
        let mut state = self.state.borrow_mut();
        if let Some(insn) = state.cache.get(&addr)
            && insn.size as usize <= code.len()
        {
            return Ok(Some(insn.clone()));
        }

        let window = &code[..code.len().min(WINDOW_BYTES)];
        let batch = state.instance.decode(addr, self.big_endian, window)?;
        ensure!(
            batch.instructions.len() <= window.len(),
            "too many instructions for input"
        );
        let mut cache = HashMap::with_capacity(batch.instructions.len());
        let mut offset = 0;
        for item in batch.instructions {
            let size = usize::from(item.size);
            ensure!(
                size != 0 && offset + size <= window.len(),
                "invalid instruction size"
            );
            let mnemonic = instruction_text(&batch.assembly, item.mnemonic, 64)?;
            let operands = instruction_text(&batch.assembly, item.operands, 512)?;
            ensure!(!mnemonic.is_empty(), "empty mnemonic");
            let start = addr
                .checked_add(offset as u64)
                .context("instruction address overflow")?;
            offset += size;
            let bytes = window[offset - size..offset].to_vec();
            let flow = match item.control_flow {
                decoder::Flow::Seq => Flow::Seq,
                decoder::Flow::Call => Flow::Call,
                decoder::Flow::IndirectCall => Flow::IndirectCall,
                decoder::Flow::Jump => Flow::Jump,
                decoder::Flow::CondJump => Flow::CondJump,
                decoder::Flow::IndirectJump => Flow::IndirectJump,
                decoder::Flow::Ret => Flow::Ret,
                decoder::Flow::Halt => Flow::Halt,
            };
            cache.insert(
                start,
                Insn {
                    addr: start,
                    size: u32::from(item.size),
                    bytes,
                    mnemonic: mnemonic.to_owned(),
                    op_str: operands.to_owned(),
                    flow,
                    target: item.target,
                    mem_ref: item.memory_reference,
                    targets: Vec::new(),
                },
            );
        }
        let result = cache.get(&addr).cloned();
        state.cache = cache;
        Ok(result)
    }
}

fn instruction_text(assembly: &str, range: decoder::TextRange, max: usize) -> Result<&str> {
    let start = range.offset as usize;
    let text = start
        .checked_add(range.size as usize)
        .and_then(|end| assembly.get(start..end))
        .context("instruction text range is outside the assembly or splits UTF-8")?;
    ensure!(valid_text(text, max), "invalid instruction text");
    Ok(text)
}

fn valid_text(text: &str, max: usize) -> bool {
    text.len() <= max && !text.chars().any(char::is_control)
}
