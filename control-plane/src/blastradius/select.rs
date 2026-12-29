//! One node of an answer whose rows a reader asks for (Story 6.6): a piece of software or a finding by its ID,
//! or what a question names.

use uuid::Uuid;

use super::question::{self, Question};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Select {
    Software(Uuid),
    Finding(String),
    Of(Question),
}

impl Select {
    pub fn parse(text: &str) -> Option<Self> {
        let id = |prefix| text.strip_prefix(prefix).filter(|id: &&str| !id.is_empty());
        if let Some(id) = id("software:").and_then(|id| Uuid::try_parse(id).ok()) {
            return Some(Self::Software(id));
        }
        if let Some(id) = id("finding:") {
            return Some(Self::Finding(id.to_owned()));
        }
        question::parse(text).map(Self::Of)
    }
}
