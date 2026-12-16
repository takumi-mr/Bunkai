//! The Android package (APK) that is open: what it holds, its manifest, and switching the
//! analysis between its parts (all the DEX files, one DEX file, or a native library).

use crate::types::*;
use crate::{Error, Result, Service, analyze_bytes};
use bunkai_core::LoadOptions;
use bunkai_core::android::{self, ApkReport, ComponentKind, EntryKind};
use std::sync::Arc;

/// An APK kept in memory so that its entries can be opened one after another.
pub(crate) struct Package {
    name: String,
    data: Arc<Vec<u8>>,
    report: ApkReport,
    /// the entry that is analysed; none for the package as a whole
    current: Option<String>,
}

impl Package {
    /// `Some` when `data` is an APK.
    pub(crate) fn detect(name: &str, data: &[u8]) -> Option<Package> {
        if !android::is_apk(data) {
            return None;
        }
        Some(Package {
            name: name.to_string(),
            data: Arc::new(data.to_vec()),
            report: android::inspect(data).ok()?,
            current: None,
        })
    }

    /// Like [`Package::detect`], for a file on disk (which is read only when it is a zip).
    pub(crate) fn detect_path(path: &str) -> Option<Package> {
        use std::io::Read;
        let mut head = [0u8; 4];
        std::fs::File::open(path).ok()?.read_exact(&mut head).ok()?;
        if &head != b"PK\x03\x04" {
            return None;
        }
        Package::detect(path, &std::fs::read(path).ok()?)
    }

    /// Mark the entry that is analysed.
    pub(crate) fn select(&mut self, entry: Option<&str>) {
        self.current = entry.map(str::to_string);
    }

    fn info(&self) -> PackageInfo {
        let kind = |k: &EntryKind| match k {
            EntryKind::Dex => "dex",
            EntryKind::NativeLib => "native",
            EntryKind::Manifest => "manifest",
            EntryKind::Resources => "resources",
            EntryKind::Signature => "signature",
            EntryKind::Other => "other",
        };
        PackageInfo {
            name: self.name.clone(),
            current: self.current.clone(),
            entries: self
                .report
                .entries
                .iter()
                // the entries nobody opens (images, layouts) would only be noise
                .filter(|e| e.kind != EntryKind::Other)
                .map(|e| PackageEntry {
                    name: e.name.clone(),
                    kind: kind(&e.kind).into(),
                    abi: e.abi.clone(),
                    size: e.size,
                })
                .collect(),
            manifest: self.report.manifest.as_ref().map(|m| PackageManifest {
                package: m.package.clone(),
                version_code: m.version_code,
                version_name: m.version_name.clone(),
                min_sdk: m.min_sdk,
                target_sdk: m.target_sdk,
                application: m.application.clone(),
                debuggable: m.debuggable,
                allow_backup: m.allow_backup,
                uses_cleartext_traffic: m.uses_cleartext_traffic,
                permissions: m.permissions.clone(),
                defined_permissions: m.defined_permissions.clone(),
                components: m
                    .components
                    .iter()
                    .map(|c| PackageComponent {
                        kind: match c.kind {
                            ComponentKind::Activity => "activity",
                            ComponentKind::Service => "service",
                            ComponentKind::Receiver => "receiver",
                            ComponentKind::Provider => "provider",
                        }
                        .into(),
                        name: c.name.clone(),
                        exposed: c.is_exposed(),
                        actions: c.actions.clone(),
                        categories: c.categories.clone(),
                        permission: c.permission.clone(),
                        launcher: c.launcher,
                    })
                    .collect(),
            }),
            manifest_error: self.report.manifest_error.clone(),
        }
    }
}

impl Service {
    /// The package that is open, if the file is an APK (or one of its parts).
    pub fn package(&self) -> Option<PackageInfo> {
        self.package.read().ok()?.as_ref().map(Package::info)
    }

    pub(crate) fn set_package(&self, p: Option<Package>) {
        if let Ok(mut g) = self.package.write() {
            *g = p;
        }
    }

    /// The protections of every native library of the open package (not only the one that is
    /// analysed).
    pub fn package_protections(&self) -> Result<Vec<LibraryProtections>> {
        let data = {
            let g = self
                .package
                .read()
                .map_err(|_| Error::internal("lock poisoned"))?;
            g.as_ref()
                .ok_or_else(|| Error::not_found("no package is open"))?
                .data
                .clone()
        };
        let libs =
            bunkai_core::protections::scan_apk(&data).map_err(|e| Error::bad(e.to_string()))?;
        Ok(libs
            .into_iter()
            .map(|l| LibraryProtections {
                name: l.name,
                abi: l.abi,
                protections: l.report.map(Protections::from),
                error: l.error,
            })
            .collect())
    }

    /// Analyse a part of the open package: a DEX file or a native library by its entry
    /// name, or all of the package when `entry` is none.
    pub fn package_select(&self, entry: Option<&str>) -> Result<Opened> {
        let (name, data, mut package) = {
            let g = self
                .package
                .read()
                .map_err(|_| Error::internal("lock poisoned"))?;
            let p = g
                .as_ref()
                .ok_or_else(|| Error::not_found("no package is open"))?;
            (
                p.name.clone(),
                p.data.clone(),
                Package {
                    name: p.name.clone(),
                    data: p.data.clone(),
                    report: p.report.clone(),
                    current: None,
                },
            )
        };
        // a project that holds the package has its own record of each part: the annotations
        // and the cached results are kept there
        if let Ok(p) = self.workspace_project()
            && let Some(e) = p
                .files()
                .iter()
                .find(|e| e.member.as_deref() == entry && p.file_path(e).to_string_lossy() == name)
                .cloned()
            && e.role != crate::project::Role::Debug
        {
            return self.open_entry(&p, &e);
        }
        let (path, bytes) = match entry {
            None => (name, data.to_vec()),
            Some(e) => {
                let listed = package.report.entries.iter().any(|x| {
                    x.name == e && matches!(x.kind, EntryKind::Dex | EntryKind::NativeLib)
                });
                if !listed {
                    return Err(Error::bad(format!(
                        "{e} is not a DEX file or native library"
                    )));
                }
                let bytes = android::extract(&data, e).map_err(Error::bad)?;
                (format!("{name}{}{e}", android::ENTRY_SEP), bytes)
            }
        };
        let prog = analyze_bytes(&path, bytes, &LoadOptions::default())?;
        let opened = self.set_program(prog, None);
        package.current = entry.map(str::to_string);
        self.set_package(Some(package));
        Ok(opened)
    }
}
