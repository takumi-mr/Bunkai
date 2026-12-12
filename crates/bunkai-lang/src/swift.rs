use crate::{Evidence, Lang};

pub struct Swift;

impl Lang for Swift {
    fn id(&self) -> &'static str {
        "swift"
    }

    fn name(&self) -> &'static str {
        "Swift"
    }

    fn detect(&self, evidence: &Evidence) -> u8 {
        // Swift classes can also have Objective-C runtime metadata.
        if evidence.sections.iter().any(|section| {
            section.ends_with(".__swift5_types") || section.ends_with(".__swift5_typeref")
        }) {
            95
        } else {
            0
        }
    }
}
