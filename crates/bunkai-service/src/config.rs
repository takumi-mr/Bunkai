//! The settings file (`bunkai.toml`) and what the engine takes from it ([ADR-0042]).
//!
//! ```toml
//! [pipeline]
//! profile = "fast"          # fast | standard | full
//! passes = ["labels", "functions", "xrefs"]   # only these passes, and what they need
//! signatures = false        # name the well-known library functions
//! decompile = "off"         # off | lazy | background | eager
//! ```
//!
//! `profile` gives the starting point and the other keys change it. Without a file the profile is
//! `standard`, which is what the engine did before the file existed.
//!
//! [ADR-0042]: ../../../docs/adr/0042-choose-the-pipeline-in-bunkai-toml.md

use bunkai_core::{PluginRegistry, Program};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::RwLock;

/// The name of the settings file that is looked for in the current directory.
pub const FILE_NAME: &str = "bunkai.toml";

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub pipeline: PipelineConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineConfig {
    pub profile: Option<Profile>,
    pub passes: Option<Vec<String>>,
    pub signatures: Option<bool>,
    pub decompile: Option<Decompile>,
}

/// A starting point for the pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    /// the passes only: no naming of library functions, no decompiler preparation
    Fast,
    /// the passes, the naming of library functions, the decompiler on request (or in the background)
    Standard,
    /// the same, and the decompiler is prepared for the whole program before the file is shown
    Full,
}

/// When the decompiler works out what all functions share (ADR-0039).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decompile {
    /// never: each function is decompiled alone
    Off,
    /// at the first request, which waits for it
    Lazy,
    /// in the background after the file is open, where the service can (the server and the app),
    /// and at the first request elsewhere
    Background,
    /// before the file is shown, as a step of opening it
    Eager,
}

/// What the settings come to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Pipeline {
    pub profile: Profile,
    /// the passes to run (`None`: all of them)
    pub passes: Option<Vec<String>>,
    pub signatures: bool,
    pub decompile: Decompile,
}

impl Default for Pipeline {
    fn default() -> Self {
        Pipeline::of(Profile::Standard)
    }
}

impl Pipeline {
    fn of(profile: Profile) -> Pipeline {
        let (signatures, decompile) = match profile {
            Profile::Fast => (false, Decompile::Off),
            Profile::Standard => (true, Decompile::Background),
            Profile::Full => (true, Decompile::Eager),
        };
        Pipeline {
            profile,
            passes: None,
            signatures,
            decompile,
        }
    }

    /// The artifacts the chosen passes provide, to run the passes that give them and what they
    /// need (`None`: everything).
    pub fn goals(&self, registry: &PluginRegistry) -> Result<Option<Vec<String>>, String> {
        self.passes
            .as_ref()
            .map(|names| Program::artifacts_of(registry, names))
            .transpose()
    }

    /// Whether the results of this pipeline are those of the default one, so that a cache made by
    /// one can serve the other.
    pub fn is_complete(&self) -> bool {
        self.passes.is_none()
    }

    /// What decides which results a cache may hold.
    pub fn fingerprint(&self) -> String {
        format!("signatures={}", self.signatures)
    }
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        toml::from_str(text).map_err(|e| e.to_string())
    }

    pub fn read(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        Config::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// The file in the directory `dir`, if there is one.
    pub fn find(dir: &Path) -> Option<std::path::PathBuf> {
        let p = dir.join(FILE_NAME);
        p.is_file().then_some(p)
    }

    /// The pipeline the settings choose: the profile, then the keys over it. A pass that does not
    /// exist is an error.
    pub fn pipeline(&self) -> Result<Pipeline, String> {
        let c = &self.pipeline;
        let mut p = Pipeline::of(c.profile.unwrap_or(Profile::Standard));
        if let Some(passes) = &c.passes {
            // the names are checked here, and not when a file is opened
            Program::artifacts_of(PluginRegistry::global(), passes)?;
            p.passes = Some(passes.clone());
        }
        if let Some(s) = c.signatures {
            p.signatures = s;
        }
        if let Some(d) = c.decompile {
            p.decompile = d;
        }
        Ok(p)
    }
}

static CURRENT: RwLock<Option<Pipeline>> = RwLock::new(None);

/// The pipeline that opening a file takes: the one that was [`set`], or the default.
pub fn pipeline() -> Pipeline {
    CURRENT
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .unwrap_or_default()
}

/// Choose the pipeline for the files opened from now on (the program calls it once, at the start).
pub fn set(pipeline: Pipeline) {
    *CURRENT
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(pipeline);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pipeline(text: &str) -> Pipeline {
        Config::parse(text).unwrap().pipeline().unwrap()
    }

    #[test]
    fn without_settings_the_pipeline_is_what_it_was() {
        let p = pipeline("");
        assert_eq!(p, Pipeline::default());
        assert!(p.passes.is_none() && p.signatures);
        assert_eq!(p.decompile, Decompile::Background);
    }

    #[test]
    fn a_profile_is_a_starting_point_that_the_keys_change() {
        let p = pipeline("[pipeline]\nprofile = \"fast\"");
        assert!(!p.signatures && p.decompile == Decompile::Off);
        let p = pipeline("[pipeline]\nprofile = \"fast\"\nsignatures = true\ndecompile = \"lazy\"");
        assert!(p.signatures && p.decompile == Decompile::Lazy);
        let p = pipeline("[pipeline]\nprofile = \"full\"");
        assert_eq!(p.decompile, Decompile::Eager);
    }

    #[test]
    fn the_passes_that_are_named_give_what_they_provide() {
        let p = pipeline("[pipeline]\npasses = [\"xrefs\"]");
        let goals = p.goals(PluginRegistry::global()).unwrap().unwrap();
        assert_eq!(goals, vec!["xrefs".to_string()]);
        assert!(!p.is_complete());
        assert!(
            pipeline("")
                .goals(PluginRegistry::global())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_mistake_in_the_file_is_an_error_that_names_it() {
        let e = Config::parse("[pipeline]\nprofil = \"fast\"").unwrap_err();
        assert!(e.contains("profil"), "{e}");
        let e = Config::parse("[pipeline]\nprofile = \"slow\"").unwrap_err();
        assert!(e.contains("slow") || e.contains("profile"), "{e}");
        assert!(Config::parse("[pipelines]").is_err());
        let e = Config::parse("[pipeline]\npasses = [\"nope\"]")
            .unwrap()
            .pipeline()
            .unwrap_err();
        assert!(e.contains("nope") && e.contains("xrefs"), "{e}");
    }
}
