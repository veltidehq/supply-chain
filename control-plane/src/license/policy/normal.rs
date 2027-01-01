//! The normal form of an SPDX ID or expression: one text for each way to write it, so it is the key of a policy
//! entry and of each part of a stored licence; and the reason why a text is none.

use spdx::{
    Expression, ParseMode,
    error::Reason,
    exception_id,
    expression::{ExprNode, Operator},
    identifiers::{EXCEPTIONS, LICENSES},
    license_id,
};

/// The old ID of a GNU licence with an exception: what the current list writes with `WITH`.
const COMBINED: [(&str, &str, &str); 7] = [
    (
        "GPL-2.0-with-autoconf-exception",
        "GPL-2.0",
        "Autoconf-exception-2.0",
    ),
    (
        "GPL-2.0-with-bison-exception",
        "GPL-2.0",
        "Bison-exception-2.2",
    ),
    (
        "GPL-2.0-with-classpath-exception",
        "GPL-2.0",
        "Classpath-exception-2.0",
    ),
    (
        "GPL-2.0-with-font-exception",
        "GPL-2.0",
        "Font-exception-2.0",
    ),
    ("GPL-2.0-with-GCC-exception", "GPL-2.0", "GCC-exception-2.0"),
    (
        "GPL-3.0-with-autoconf-exception",
        "GPL-3.0",
        "Autoconf-exception-3.0",
    ),
    ("GPL-3.0-with-GCC-exception", "GPL-3.0", "GCC-exception-3.1"),
];
/// Deprecated and unknown IDs parse too: this module has its own words for them.
const MODE: ParseMode = ParseMode {
    allow_slash_as_or_operator: false,
    allow_imprecise_license_names: false,
    allow_postfix_plus_on_gpl: false,
    allow_deprecated: true,
    allow_unknown: true,
};
/// A longer stored value is a licence text and no expression; it also bounds how deep brackets can nest.
const LONGEST: usize = 2000;

/// An expression in its normal form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Normal {
    pub text: String,
    pub node: Node,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    License {
        /// The licence without its exception; None when it has none.
        plain: Option<String>,
        /// Whether the licence and its exception are in the SPDX list.
        listed: bool,
    },
    And(Vec<Normal>),
    Or(Vec<Normal>),
}

/// The normal form of a policy entry, or why it is none.
pub fn entry(text: &str) -> Result<String, String> {
    let (words, unknown) = spelled(text);
    if let Some(reason) = unknown {
        return Err(reason);
    }
    parse(&words).map(|normal| normal.text)
}

/// A stored value as an expression; an ID that is not in the SPDX list stays as it is. None when it is no expression.
pub fn stored(text: &str) -> Option<Normal> {
    (text.len() <= LONGEST)
        .then(|| parse(&spelled(text).0).ok())
        .flatten()
}

/// The words of `text` in their SPDX spelling with one blank between them, and why the first wrong ID is wrong.
fn spelled(text: &str) -> (String, Option<String>) {
    let spaced = text.replace('(', " ( ").replace(')', " ) ");
    let mut words: Vec<String> = Vec::new();
    let mut unknown = None;
    for word in spaced.split_whitespace() {
        let operator = ["AND", "OR", "WITH", "(", ")"]
            .into_iter()
            .find(|known| known.eq_ignore_ascii_case(word));
        let exception = words.last().is_some_and(|last| last == "WITH");
        let known = match operator {
            Some(operator) => Some(operator.to_owned()),
            None if exception => exception_named(word).map(str::to_owned),
            None => license_named(word),
        };
        if known.is_none() && !own(word, exception) {
            unknown.get_or_insert_with(|| no_id(word, exception));
        }
        words.push(known.unwrap_or_else(|| word.to_owned()));
    }
    (words.join(" "), unknown)
}

fn no_id(word: &str, exception: bool) -> String {
    if exception {
        return format!("{word} is not an SPDX exception ID");
    }
    if ["NOASSERTION", "NONE"]
        .iter()
        .any(|none| none.eq_ignore_ascii_case(word))
    {
        return format!("{word} is not a licence");
    }
    format!("{word} is not an SPDX licence ID; an own licence starts with LicenseRef-")
}

/// A licence or an exception outside the SPDX list, as SPDX names one.
fn own(word: &str, exception: bool) -> bool {
    let name = |text: &str| {
        let allowed = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '.';
        !text.is_empty() && text.chars().all(allowed)
    };
    let prefix = if exception {
        "AdditionRef-"
    } else {
        "LicenseRef-"
    };
    let (document, reference) = match word.split_once(':') {
        Some((document, reference)) => (Some(document), reference),
        None => (None, word),
    };
    reference.strip_prefix(prefix).is_some_and(name)
        && document.is_none_or(|document| document.strip_prefix("DocumentRef-").is_some_and(name))
}

/// The current SPDX spelling of a licence ID, with the `+` that only other licences than the GNU ones keep.
fn license_named(word: &str) -> Option<String> {
    let id = word.strip_suffix('+').unwrap_or(word);
    // `license_id` ignores each `+` at the end.
    if id.ends_with('+') {
        return None;
    }
    let exact = license_id(id).map(|found| found.name);
    let same = || {
        LICENSES
            .iter()
            .map(|license| license.name)
            .find(|name| name.eq_ignore_ascii_case(id))
    };
    let name = exact.or_else(same).filter(|name| *name != "NOASSERTION")?;
    let plus = id != word;
    let gnu = |stem: &str, later: bool| {
        let suffix = if later { "or-later" } else { "only" };
        format!("{stem}-{suffix}")
    };
    if let Some((_, stem, exception)) = COMBINED.iter().find(|(old, ..)| *old == name) {
        return Some(format!("{} WITH {exception}", gnu(stem, plus)));
    }
    let stem = name
        .strip_suffix("-only")
        .or_else(|| name.strip_suffix("-or-later"))
        .unwrap_or(name);
    if license_id(&gnu(stem, false)).is_some() {
        return Some(gnu(stem, plus || name.ends_with("-or-later")));
    }
    Some(format!("{name}{}", if plus { "+" } else { "" }))
}

fn exception_named(word: &str) -> Option<&'static str> {
    let same = || {
        EXCEPTIONS
            .iter()
            .map(|exception| exception.name)
            .find(|name| name.eq_ignore_ascii_case(word))
    };
    exception_id(word).map(|found| found.name).or_else(same)
}

/// `text` has one blank between its words, as `spelled` writes it.
fn parse(text: &str) -> Result<Normal, String> {
    let broken = || "it is not an SPDX expression".to_owned();
    let expression = Expression::parse_mode(text, MODE).map_err(|error| match error.reason {
        Reason::Empty => "it is empty".to_owned(),
        Reason::UnclosedParens => "a bracket is not closed".to_owned(),
        Reason::UnopenedParens => "a bracket is closed and not opened".to_owned(),
        Reason::Unexpected(_) => match text.get(error.span) {
            Some(word) if !word.is_empty() => {
                format!("{word} cannot be there; write AND or OR between two licences")
            }
            _ => "a licence is missing at its end".to_owned(),
        },
        _ => broken(),
    })?;
    let mut stack: Vec<Normal> = Vec::new();
    for node in expression.iter() {
        let next = match node {
            ExprNode::Req(license) => {
                let from = usize::try_from(license.span.start).unwrap_or(usize::MAX);
                leaf(text.get(from..).ok_or_else(broken)?)
            }
            ExprNode::Op(operator) => {
                let (right, left) = (stack.pop(), stack.pop());
                join(
                    *operator,
                    left.ok_or_else(broken)?,
                    right.ok_or_else(broken)?,
                )
            }
        };
        stack.push(next);
    }
    stack.pop().ok_or_else(broken)
}

/// The licence at the start of `rest`, with its exception.
/// NOTE: from the text, since the crate gives an ID that it does not know the prefix `LicenseRef-`.
fn leaf(rest: &str) -> Normal {
    let end = [" AND ", " OR ", " )"]
        .iter()
        .filter_map(|end| rest.find(end))
        .min();
    let text = end.and_then(|end| rest.get(..end)).unwrap_or(rest);
    let (license, exception) = match text.split_once(" WITH ") {
        Some((license, exception)) => (license, Some(exception)),
        None => (text, None),
    };
    let listed = license_named(license).is_some()
        && exception.is_none_or(|exception| exception_named(exception).is_some());
    Normal {
        text: text.to_owned(),
        node: Node::License {
            plain: exception.map(|_| license.to_owned()),
            listed,
        },
    }
}

/// `left` and `right` under one operator: flat, sorted, each part one time.
fn join(operator: Operator, left: Normal, right: Normal) -> Normal {
    let mut parts = Vec::new();
    for side in [left, right] {
        match (operator, side.node) {
            (Operator::And, Node::And(inner)) | (Operator::Or, Node::Or(inner)) => {
                parts.extend(inner);
            }
            (_, node) => parts.push(Normal {
                text: side.text,
                node,
            }),
        }
    }
    parts.sort_by(|one, other| one.text.cmp(&other.text));
    parts.dedup_by(|one, other| one.text == other.text);
    if parts.len() == 1
        && let Some(only) = parts.pop()
    {
        return only;
    }
    let written = |part: &Normal| match (operator, &part.node) {
        (Operator::And, Node::Or(_)) => format!("({})", part.text),
        _ => part.text.clone(),
    };
    let texts: Vec<String> = parts.iter().map(written).collect();
    match operator {
        Operator::And => Normal {
            text: texts.join(" AND "),
            node: Node::And(parts),
        },
        Operator::Or => Normal {
            text: texts.join(" OR "),
            node: Node::Or(parts),
        },
    }
}

#[cfg(test)]
mod tests;
