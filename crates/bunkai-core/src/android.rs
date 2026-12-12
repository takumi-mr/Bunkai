//! Android packages (APK): what is inside, and the decoded `AndroidManifest.xml`.
//!
//! An APK is a zip archive. [`inspect`] lists its entries by role (DEX files, native
//! libraries per ABI, manifest, resources) and decodes the binary XML manifest into a
//! [`Manifest`]: package, SDK levels, permissions and the four kinds of component.

use serde::Serialize;
use std::io::{Cursor, Read};

const ZIP_MAGIC: [u8; 4] = *b"PK\x03\x04";
const MANIFEST: &str = "AndroidManifest.xml";
/// Limit on the unpacked manifest, against decompression bombs.
const MAX_MANIFEST: u64 = 64 << 20;

/// Does this zip archive look like an APK (it has a binary `AndroidManifest.xml`)?
pub fn is_apk(data: &[u8]) -> bool {
    data.starts_with(&ZIP_MAGIC)
        && zip::ZipArchive::new(Cursor::new(data)).is_ok_and(|mut z| z.by_name(MANIFEST).is_ok())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// `classes.dex`, `classes2.dex`, ...
    Dex,
    /// `lib/<abi>/*.so`
    NativeLib,
    Manifest,
    /// `resources.arsc`
    Resources,
    /// `META-INF/*.RSA`, `.DSA`, `.EC` and `.SF`
    Signature,
    Other,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApkEntry {
    pub name: String,
    pub kind: EntryKind,
    /// the ABI directory of a native library (`arm64-v8a`)
    pub abi: Option<String>,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentKind {
    Activity,
    Service,
    Receiver,
    Provider,
}

#[derive(Debug, Clone, Serialize)]
pub struct Component {
    pub kind: ComponentKind,
    /// the class name, with the package prepended to a relative name
    pub name: String,
    /// the `android:exported` attribute, when written
    pub exported: Option<bool>,
    pub actions: Vec<String>,
    pub categories: Vec<String>,
    pub permission: Option<String>,
    /// has a `MAIN` action and a `LAUNCHER` category
    pub launcher: bool,
}

impl Component {
    /// Can other apps start it? An unset `exported` means yes when there is an intent filter
    /// (before Android 12) and no otherwise.
    pub fn is_exposed(&self) -> bool {
        self.exported
            .unwrap_or(!self.actions.is_empty() || !self.categories.is_empty())
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Manifest {
    pub package: String,
    pub version_code: Option<u32>,
    pub version_name: Option<String>,
    pub min_sdk: Option<u32>,
    pub target_sdk: Option<u32>,
    /// the `Application` class, when the app has its own
    pub application: Option<String>,
    pub debuggable: bool,
    pub allow_backup: Option<bool>,
    pub uses_cleartext_traffic: Option<bool>,
    pub permissions: Vec<String>,
    /// permissions the app defines itself
    pub defined_permissions: Vec<String>,
    pub components: Vec<Component>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApkReport {
    pub entries: Vec<ApkEntry>,
    pub manifest: Option<Manifest>,
    /// why the manifest could not be decoded
    pub manifest_error: Option<String>,
}

/// List the entries of an APK and decode its manifest.
pub fn inspect(data: &[u8]) -> Result<ApkReport, String> {
    let mut zip =
        zip::ZipArchive::new(Cursor::new(data)).map_err(|e| format!("bad archive: {e}"))?;
    let mut entries = vec![];
    for i in 0..zip.len() {
        let Ok(f) = zip.by_index_raw(i) else { continue };
        if f.is_dir() {
            continue;
        }
        let Ok(name) = f.name() else { continue };
        let name = name.to_string();
        let (kind, abi) = classify(&name);
        entries.push(ApkEntry {
            name,
            kind,
            abi,
            size: f.size(),
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let (manifest, manifest_error) = match read_entry(&mut zip, MANIFEST) {
        Ok(bytes) => match parse_manifest(&bytes) {
            Ok(m) => (Some(m), None),
            Err(e) => (None, Some(e)),
        },
        Err(e) => (None, Some(e)),
    };
    Ok(ApkReport {
        entries,
        manifest,
        manifest_error,
    })
}

/// The separator between an archive path and the entry inside it: `app.apk!/lib/arm64-v8a/libx.so`.
pub const ENTRY_SEP: &str = "!/";
/// Limit on one extracted entry.
const MAX_ENTRY: u64 = 512 << 20;

/// Split `app.apk!/lib/x.so` into the archive path and the entry name.
pub fn split_entry(path: &str) -> Option<(&str, &str)> {
    path.split_once(ENTRY_SEP)
        .filter(|(a, e)| !a.is_empty() && !e.is_empty())
}

/// Unpack one entry of an APK (or any zip archive).
pub fn extract(data: &[u8], name: &str) -> Result<Vec<u8>, String> {
    let mut zip =
        zip::ZipArchive::new(Cursor::new(data)).map_err(|e| format!("bad archive: {e}"))?;
    read_limited(&mut zip, name, MAX_ENTRY)
}

fn read_entry(zip: &mut zip::ZipArchive<Cursor<&[u8]>>, name: &str) -> Result<Vec<u8>, String> {
    read_limited(zip, name, MAX_MANIFEST)
}

fn read_limited(
    zip: &mut zip::ZipArchive<Cursor<&[u8]>>,
    name: &str,
    limit: u64,
) -> Result<Vec<u8>, String> {
    let entry = zip.by_name(name).map_err(|e| format!("{name}: {e}"))?;
    let mut out = vec![];
    entry
        .take(limit + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("{name}: {e}"))?;
    if out.len() as u64 > limit {
        return Err(format!("{name} unpacks to too much data"));
    }
    Ok(out)
}

fn classify(name: &str) -> (EntryKind, Option<String>) {
    if name == MANIFEST {
        return (EntryKind::Manifest, None);
    }
    if name == "resources.arsc" {
        return (EntryKind::Resources, None);
    }
    if !name.contains('/') && name.starts_with("classes") && name.ends_with(".dex") {
        let n = &name["classes".len()..name.len() - ".dex".len()];
        if n.bytes().all(|b| b.is_ascii_digit()) {
            return (EntryKind::Dex, None);
        }
    }
    if let Some(rest) = name.strip_prefix("lib/")
        && let Some((abi, file)) = rest.split_once('/')
        && !file.contains('/')
        && file.ends_with(".so")
    {
        return (EntryKind::NativeLib, Some(abi.to_string()));
    }
    if let Some(rest) = name.strip_prefix("META-INF/")
        && !rest.contains('/')
        && [".RSA", ".DSA", ".EC", ".SF"]
            .iter()
            .any(|e| rest.to_ascii_uppercase().ends_with(e))
    {
        return (EntryKind::Signature, None);
    }
    (EntryKind::Other, None)
}

// ------------------------------------------------------------------ binary XML

const RES_STRING_POOL: u16 = 0x0001;
const RES_XML: u16 = 0x0003;
const RES_XML_START_ELEMENT: u16 = 0x0102;
const RES_XML_END_ELEMENT: u16 = 0x0103;
const RES_XML_RESOURCE_MAP: u16 = 0x0180;
const UTF8_FLAG: u32 = 1 << 8;

const TYPE_REFERENCE: u8 = 0x01;
const TYPE_STRING: u8 = 0x03;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;

fn u16_at(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?))
}
fn u32_at(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?))
}

/// A string of a UTF-8 or UTF-16 pool, starting at `o`.
fn pool_string(d: &[u8], o: usize, utf8: bool) -> Option<String> {
    if utf8 {
        // the length in UTF-16 units, then the length in bytes; each is one or two bytes
        let skip = |o: usize| -> Option<(usize, usize)> {
            let b = *d.get(o)? as usize;
            if b & 0x80 != 0 {
                Some((((b & 0x7f) << 8) | *d.get(o + 1)? as usize, 2))
            } else {
                Some((b, 1))
            }
        };
        let (_, n1) = skip(o)?;
        let (len, n2) = skip(o + n1)?;
        let start = o + n1 + n2;
        Some(String::from_utf8_lossy(d.get(start..start + len)?).into_owned())
    } else {
        let first = u16_at(d, o)? as usize;
        let (len, start) = if first & 0x8000 != 0 {
            (((first & 0x7fff) << 16) | u16_at(d, o + 2)? as usize, o + 4)
        } else {
            (first, o + 2)
        };
        let units: Vec<u16> = (0..len)
            .map(|i| u16_at(d, start + i * 2))
            .collect::<Option<_>>()?;
        Some(String::from_utf16_lossy(&units))
    }
}

fn parse_pool(d: &[u8], at: usize) -> Option<Vec<String>> {
    let header = u16_at(d, at + 2)? as usize;
    let size = u32_at(d, at + 4)? as usize;
    let count = u32_at(d, at + 8)? as usize;
    let flags = u32_at(d, at + 16)?;
    let strings = u32_at(d, at + 20)? as usize;
    // each string takes at least an offset
    if count > size / 4 {
        return None;
    }
    let chunk = d.get(at..at.checked_add(size)?)?;
    (0..count)
        .map(|i| {
            let off = u32_at(chunk, header + i * 4)? as usize;
            pool_string(chunk, strings.checked_add(off)?, flags & UTF8_FLAG != 0)
        })
        .collect()
}

/// The names of the framework attributes that are kept when the names are stripped
/// from the string pool (they are then found by resource id).
fn framework_attr(id: u32) -> Option<&'static str> {
    Some(match id {
        0x0101_0003 => "name",
        0x0101_0010 => "exported",
        0x0101_000f => "debuggable",
        0x0101_001b => "permission",
        0x0101_0280 => "allowBackup",
        0x0101_020c => "minSdkVersion",
        0x0101_0270 => "targetSdkVersion",
        0x0101_021b => "versionCode",
        0x0101_021c => "versionName",
        0x0101_04ec => "usesCleartextTraffic",
        _ => return None,
    })
}

#[derive(Default)]
struct Attrs(Vec<(String, String)>);

impl Attrs {
    fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
    fn flag(&self, name: &str) -> Option<bool> {
        self.get(name).map(|v| v == "true")
    }
    fn number(&self, name: &str) -> Option<u32> {
        self.get(name)?.parse().ok()
    }
}

/// Decode a binary `AndroidManifest.xml`.
pub fn parse_manifest(d: &[u8]) -> Result<Manifest, String> {
    let bad = || "malformed binary XML".to_string();
    if u16_at(d, 0) != Some(RES_XML) {
        return Err("not a binary XML file".into());
    }
    let mut pos = u16_at(d, 2).ok_or_else(bad)? as usize;
    let end = (u32_at(d, 4).ok_or_else(bad)? as usize).min(d.len());
    let mut pool: Vec<String> = vec![];
    let mut resource_ids: Vec<u32> = vec![];
    let mut m = Manifest::default();
    // the open elements, with the component being read
    let mut path: Vec<String> = vec![];
    let mut component: Option<Component> = None;

    while pos + 8 <= end {
        let kind = u16_at(d, pos).ok_or_else(bad)?;
        let header = u16_at(d, pos + 2).ok_or_else(bad)? as usize;
        let size = u32_at(d, pos + 4).ok_or_else(bad)? as usize;
        if size < 8 || pos + size > end {
            return Err(bad());
        }
        match kind {
            RES_STRING_POOL => pool = parse_pool(d, pos).ok_or_else(bad)?,
            RES_XML_RESOURCE_MAP => {
                resource_ids = (header..size)
                    .step_by(4)
                    .filter_map(|o| u32_at(d, pos + o))
                    .collect();
            }
            RES_XML_START_ELEMENT => {
                let text = |i: u32| pool.get(i as usize).cloned().unwrap_or_default();
                // node header (16 bytes), then namespace, name, attribute table
                let name = text(u32_at(d, pos + 20).ok_or_else(bad)?);
                let attr_start = u16_at(d, pos + 24).ok_or_else(bad)? as usize;
                let attr_size = (u16_at(d, pos + 26).ok_or_else(bad)? as usize).max(20);
                let attr_count = u16_at(d, pos + 28).ok_or_else(bad)? as usize;
                let mut attrs = Attrs::default();
                for i in 0..attr_count {
                    let a = pos + 16 + attr_start + i * attr_size;
                    let name_idx = u32_at(d, a + 4).ok_or_else(bad)?;
                    let raw = u32_at(d, a + 8).ok_or_else(bad)?;
                    let ty = *d.get(a + 15).ok_or_else(bad)?;
                    let data = u32_at(d, a + 16).ok_or_else(bad)?;
                    let by_id = resource_ids
                        .get(name_idx as usize)
                        .and_then(|&id| framework_attr(id));
                    let mut attr = text(name_idx);
                    if let Some(n) = by_id
                        && attr != n
                    {
                        attr = n.to_string();
                    }
                    let value = match ty {
                        TYPE_STRING => text(data),
                        TYPE_INT_BOOLEAN => (data != 0).to_string(),
                        TYPE_INT_DEC => data.to_string(),
                        TYPE_INT_HEX => format!("0x{data:x}"),
                        TYPE_REFERENCE => format!("@0x{data:x}"),
                        _ if raw != u32::MAX => text(raw),
                        _ => format!("0x{data:x}"),
                    };
                    attrs.0.push((attr, value));
                }
                start_element(&mut m, &mut component, &path, &name, &attrs);
                path.push(name);
            }
            RES_XML_END_ELEMENT => {
                if let Some(name) = path.pop()
                    && path.len() == 2
                    && path[0] == "manifest"
                    && path[1] == "application"
                    && let Some(mut c) = component.take_if(|_| is_component(&name))
                {
                    c.launcher = c.actions.iter().any(|x| x == "android.intent.action.MAIN")
                        && c.categories
                            .iter()
                            .any(|x| x == "android.intent.category.LAUNCHER");
                    m.components.push(c);
                }
            }
            _ => {}
        }
        pos += size;
    }
    if m.package.is_empty() {
        return Err("the file has no <manifest package>".into());
    }
    Ok(m)
}

fn is_component(tag: &str) -> bool {
    matches!(
        tag,
        "activity" | "activity-alias" | "service" | "receiver" | "provider"
    )
}

fn absolute(package: &str, name: &str) -> String {
    if name.starts_with('.') {
        format!("{package}{name}")
    } else if name.contains('.') {
        name.to_string()
    } else {
        format!("{package}.{name}")
    }
}

fn start_element(
    m: &mut Manifest,
    component: &mut Option<Component>,
    path: &[String],
    name: &str,
    a: &Attrs,
) {
    let parent = path.last().map(String::as_str);
    match (parent, name) {
        (None, "manifest") => {
            m.package = a.get("package").unwrap_or_default().to_string();
            m.version_code = a.number("versionCode");
            m.version_name = a.get("versionName").map(str::to_string);
        }
        (Some("manifest"), "uses-sdk") => {
            m.min_sdk = a.number("minSdkVersion");
            m.target_sdk = a.number("targetSdkVersion");
        }
        (Some("manifest"), "uses-permission" | "uses-permission-sdk-23") => {
            if let Some(p) = a.get("name") {
                m.permissions.push(p.to_string());
            }
        }
        (Some("manifest"), "permission") => {
            if let Some(p) = a.get("name") {
                m.defined_permissions.push(p.to_string());
            }
        }
        (Some("manifest"), "application") => {
            m.application = a.get("name").map(|n| absolute(&m.package, n));
            m.debuggable = a.flag("debuggable").unwrap_or(false);
            m.allow_backup = a.flag("allowBackup");
            m.uses_cleartext_traffic = a.flag("usesCleartextTraffic");
        }
        (Some("application"), tag) if is_component(tag) => {
            let kind = match tag {
                "service" => ComponentKind::Service,
                "receiver" => ComponentKind::Receiver,
                "provider" => ComponentKind::Provider,
                _ => ComponentKind::Activity,
            };
            *component = Some(Component {
                kind,
                name: absolute(&m.package, a.get("name").unwrap_or_default()),
                exported: a.flag("exported"),
                actions: vec![],
                categories: vec![],
                permission: a.get("permission").map(str::to_string),
                launcher: false,
            });
        }
        (Some("intent-filter"), "action") => {
            if let (Some(c), Some(v)) = (component.as_mut(), a.get("name")) {
                c.actions.push(v.to_string());
            }
        }
        (Some("intent-filter"), "category") => {
            if let (Some(c), Some(v)) = (component.as_mut(), a.get("name")) {
                c.categories.push(v.to_string());
            }
        }
        _ => {}
    }
}
