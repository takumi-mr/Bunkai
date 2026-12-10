use crate::{Evidence, Lang};

/// The default: machine code shown as C, nothing language-specific applied.
pub struct C;

impl Lang for C {
    fn id(&self) -> &'static str {
        "c"
    }
    fn name(&self) -> &'static str {
        "C / C++"
    }
    fn detect(&self, _: &Evidence) -> u8 {
        0
    }
}
