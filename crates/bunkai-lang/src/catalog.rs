//! Compiler metadata and the rules that select an ABI from it.

use bunkai_core::Arch;
use bunkai_llvm::Abi;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl Version {
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

/// A half-open range inferred from a binary format, or an embedded version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionEvidence {
    Exact(Version),
    Range {
        first: Version,
        before: Option<Version>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompilerMetadata {
    pub toolchain: &'static str,
    pub version: Option<VersionEvidence>,
}

/// Earlier entries are preferred. An unconstrained rule can serve as the fallback.
pub(crate) struct AbiRule {
    pub arch: Arch,
    pub toolchain: &'static str,
    pub from: Option<Version>,
    pub before: Option<Version>,
    pub abi: fn() -> Abi,
}

impl AbiRule {
    fn matches(&self, arch: Arch, compiler: CompilerMetadata) -> bool {
        if self.arch != arch || self.toolchain != compiler.toolchain {
            return false;
        }
        if self.from.is_none() && self.before.is_none() {
            return true;
        }
        match compiler.version {
            Some(VersionEvidence::Exact(v)) => {
                self.from.is_none_or(|from| from <= v)
                    && self.before.is_none_or(|before| v < before)
            }
            Some(VersionEvidence::Range { first, before }) => {
                self.from.is_none_or(|from| from <= first)
                    && self
                        .before
                        .is_none_or(|limit| before.is_some_and(|end| end <= limit))
            }
            None => false,
        }
    }
}

pub(crate) fn select_abi(rules: &[AbiRule], arch: Arch, compiler: CompilerMetadata) -> Option<Abi> {
    rules
        .iter()
        .find(|rule| rule.matches(arch, compiler))
        .map(|rule| (rule.abi)())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uncertain_versions_use_the_fallback() {
        let before = Version::new(1, 17, 0);
        let rule = AbiRule {
            arch: Arch::X86_64,
            toolchain: "test",
            from: None,
            before: Some(before),
            abi: Abi::go_stack,
        };
        let fallback = AbiRule {
            before: None,
            abi: Abi::go,
            ..rule
        };
        let rules = [rule, fallback];
        let info = |first, before| CompilerMetadata {
            toolchain: "test",
            version: Some(VersionEvidence::Range { first, before }),
        };
        let one_sixteen = Version::new(1, 16, 0);
        assert!(
            select_abi(&rules, Arch::X86_64, info(one_sixteen, Some(before)))
                .unwrap()
                .uses_go_stack()
        );
        assert!(
            !select_abi(
                &rules,
                Arch::X86_64,
                info(one_sixteen, Some(Version::new(1, 18, 0))),
            )
            .unwrap()
            .uses_go_stack()
        );
        assert!(select_abi(&rules, Arch::Arm64, info(one_sixteen, Some(before))).is_none());
    }
}
