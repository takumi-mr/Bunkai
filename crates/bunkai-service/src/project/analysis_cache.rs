//! The analysis snapshot of one project file, `cache/<id>.analysis.msgpack`:
//!
//! ```text
//! MAGIC    8 bytes
//! Key      MessagePack: what the snapshot was made from
//! Body     MessagePack: the built-in pass output and the binary's final symbols
//! SHA-256  32 bytes, of everything before it
//! ```
//!
//! A snapshot that does not match its key or checksum is ignored and rebuilt.
//! See ADR-0023.

use super::{Cached, io};
use crate::{Error, RawOptions, Result};
use bunkai_core::loader::Symbol;
use bunkai_core::{AnalysisSnapshot, Binary, Program};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::io::{BufWriter, Write};
use std::path::Path;

const MAGIC: &[u8; 8] = b"BKAISNAP";
/// Bump whenever the layout or a serialized type (`Function`, `Insn`, `Xref`...) changes:
/// unlike the analyzer version, it also protects development builds.
const FORMAT: u32 = 3;
const DIGEST_LEN: usize = 32;

/// What a snapshot describes. It is used only when every field matches.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Key {
    format: u32,
    analyzer: String,
    sha256: String,
    debug_sha256: Vec<String>,
    raw: RawOptions,
    /// what the pipeline of the analysis decides about the results (`config::Pipeline::fingerprint`)
    pipeline: String,
}

impl Key {
    pub(super) fn new(sha256: String, debug_sha256: Vec<String>, raw: &RawOptions) -> Key {
        Key {
            format: FORMAT,
            analyzer: env!("CARGO_PKG_VERSION").into(),
            sha256,
            debug_sha256,
            raw: raw.clone(),
            pipeline: crate::config::pipeline().fingerprint(),
        }
    }

    pub(super) fn summary(&self, p: &Program) -> Cached {
        let info = &p.bin.info;
        Cached {
            analyzer: self.analyzer.clone(),
            sha256: self.sha256.clone(),
            debug_sha256: self.debug_sha256.clone(),
            raw: self.raw.clone(),
            format: format!("{:?}", info.format),
            arch: format!("{:?}", info.arch),
            functions: p.functions.len(),
            imports: p.bin.imports.len(),
            exports: p.bin.exports.len(),
            libraries: info.libraries.clone(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Body<'a> {
    analysis: AnalysisSnapshot<'a>,
    /// Signature identification adds symbols after loading, so the loader's are not enough.
    symbols: Cow<'a, [Symbol]>,
}

/// A snapshot read back from disk, checked against its key.
pub(super) struct Snapshot(Body<'static>);

impl Snapshot {
    /// The program of `bin`, which must be the binary the key was made from.
    pub(super) fn restore(self, mut bin: Binary) -> Result<Program> {
        let Body { analysis, symbols } = self.0;
        bin.symbols = symbols.into_owned();
        Program::from_analysis_snapshot(bin, analysis).map_err(Error::bad)
    }
}

/// The snapshot at `path`, if it was made for `key` and is intact.
pub(super) fn read(path: &Path, key: &Key) -> Option<Snapshot> {
    // like the summary, never follow a link placed in the cache directory
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let data = std::fs::read(path).ok()?;
    let rest = data.strip_prefix(MAGIC)?;
    let split = rest.len().checked_sub(DIGEST_LEN)?;
    let (mut content, digest) = rest.split_at(split);
    let stored: Key = rmp_serde::from_read(&mut content).ok()?;
    if stored != *key {
        return None;
    }
    if Sha256::digest(&data[..data.len() - DIGEST_LEN]).as_slice() != digest {
        return None;
    }
    let body: Body<'static> = rmp_serde::from_read(&mut content).ok()?;
    content.is_empty().then_some(Snapshot(body))
}

/// Save the analysis of `program`, made from what `key` describes.
pub(super) fn write(path: &Path, key: &Key, program: &Program) -> Result<()> {
    let body = Body {
        analysis: program.analysis_snapshot(),
        symbols: Cow::Borrowed(&program.bin.symbols),
    };
    replace(path, |out| {
        let mut out = Hashing {
            inner: out,
            hash: Sha256::new(),
        };
        out.write_all(MAGIC).map_err(|e| io(path, e))?;
        rmp_serde::encode::write_named(&mut out, key)
            .map_err(|e| Error::internal(e.to_string()))?;
        rmp_serde::encode::write_named(&mut out, &body)
            .map_err(|e| Error::internal(e.to_string()))?;
        let digest = out.hash.finalize();
        out.inner.write_all(&digest).map_err(|e| io(path, e))
    })
}

/// Write a file through a temporary file in the same directory and rename it into
/// place, so a reader never sees half a file and a link at `path` is replaced, not followed.
pub(super) fn replace(path: &Path, write: impl FnOnce(&mut dyn Write) -> Result<()>) -> Result<()> {
    let dir = path.parent().expect("a file inside the cache directory");
    let mut tmp = tempfile::Builder::new()
        .prefix(".tmp-")
        .tempfile_in(dir)
        .map_err(|e| io(dir, e))?;
    {
        let mut out = BufWriter::new(tmp.as_file_mut());
        write(&mut out)?;
        out.flush().map_err(|e| io(path, e))?;
    }
    tmp.persist(path).map_err(|e| io(path, e.error))?;
    Ok(())
}

/// Hashes what passes through it.
struct Hashing<W> {
    inner: W,
    hash: Sha256,
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{analyze_binary, load_binary};
    use bunkai_core::loader::SymbolKind;

    const SAMPLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../samples/hello_x64.elf");

    fn load() -> Binary {
        let data = std::fs::read(SAMPLE).unwrap();
        load_binary(
            SAMPLE,
            data,
            &RawOptions::default().to_load_options().unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn a_snapshot_restores_symbols_and_checks_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.analysis.msgpack");
        let mut program = analyze_binary(load()).unwrap();
        // what signature identification would add
        program.bin.symbols.push(Symbol {
            name: "identified".into(),
            addr: 0x1189,
            size: 1,
            kind: SymbolKind::Function,
        });
        let key = Key::new("00".into(), Vec::new(), &RawOptions::default());
        write(&path, &key, &program).unwrap();

        let restored = read(&path, &key).unwrap().restore(load()).unwrap();
        assert!(restored.bin.symbols.iter().any(|s| s.name == "identified"));
        assert_eq!(restored.functions.len(), program.functions.len());

        let other = Key::new("01".into(), Vec::new(), &RawOptions::default());
        assert!(read(&path, &other).is_none());
        let attached = Key::new("00".into(), vec!["debug".into()], &RawOptions::default());
        assert!(read(&path, &attached).is_none());
        // a truncated file is rejected
        let data = std::fs::read(&path).unwrap();
        std::fs::write(&path, &data[..data.len() / 2]).unwrap();
        assert!(read(&path, &key).is_none());
    }
}
