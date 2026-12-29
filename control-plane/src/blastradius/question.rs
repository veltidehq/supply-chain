//! Reads a question: a vulnerability ID, a package with a version or a version range, or an image digest;
//! node.rs: the exact forms of a node of the map. Everything else is refused, because an exact version that
//! nothing has would be a false zero.

mod node;

use crate::inventory::match_key;
pub use node::{Exact, Fingerprint, Workload};

/// The most characters of a typed question.
const LONGEST: usize = 300;
/// The most characters of a form: an SBOM can name a long version.
const LONGEST_FORM: usize = 2048;
const DIGEST: &str = "sha256:";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Question {
    /// The ID in its usual case when that is known, else as typed.
    Vulnerability(String),
    Package(Asked),
    /// One package version, as the form of its node has it.
    Exact(Exact),
    Digest(Fingerprint),
    Place(Workload),
}

impl Question {
    /// The `kind` of the contract.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Vulnerability(_) => "vulnerability",
            Self::Package(_) | Self::Exact(_) => "package",
            Self::Digest(_) => "digest",
            Self::Place(_) => "place",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    pub name: String,
    version: Version,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Version {
    Exact(String),
    /// `2.17` of `2.17.x`: whole numbers, so `1.0.2.x` has `1.0.2k` and `2.17.x` has no `2.171`.
    Prefix(String),
}

/// The question in `text`; None when it has none of the forms.
pub fn parse(text: &str) -> Option<Question> {
    let text = text.trim();
    let length = text.chars().count();
    if text.is_empty() || length > LONGEST_FORM || text.chars().any(char::is_control) {
        return None;
    }
    if let Some(form) = node::parse(text) {
        return form;
    }
    if length > LONGEST {
        return None;
    }
    let (name, last) = text.rsplit_once('@').unwrap_or(("", text));
    if last.to_ascii_lowercase().starts_with(DIGEST) {
        let digest = digest_of(last, DIGEST, 64)?;
        return Some(Question::Digest(Fingerprint { digest, name: None }));
    }
    if text.contains('@') {
        return package(name, last).map(Question::Package);
    }
    vulnerability(text).map(Question::Vulnerability)
}

/// `text` in lower case when it is `prefix` and `length` hex digits.
fn digest_of(text: &str, prefix: &str, length: usize) -> Option<String> {
    let text = text.to_ascii_lowercase();
    let hex = text.strip_prefix(prefix)?;
    (hex.len() == length && hex.bytes().all(|byte| byte.is_ascii_hexdigit())).then_some(text)
}

/// The databases whose IDs can be letters only.
const OF_LETTERS: [&str; 2] = ["CGA", "DHI"];

/// A CVE ID, a GHSA ID, or another database's: its name in upper case, then parts with a digit; in lower case
/// only before a year, so that `log4j-2.17.0` is refused and not looked up.
fn vulnerability(text: &str) -> Option<String> {
    let upper = text.to_ascii_uppercase();
    let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    if let Some(rest) = upper.strip_prefix("CVE-") {
        let (year, number) = rest.split_once('-')?;
        let valid = year.len() == 4 && number.len() >= 4 && digits(year) && digits(number);
        return valid.then_some(upper);
    }
    if let Some(rest) = upper.strip_prefix("GHSA-") {
        let parts: Vec<&str> = rest.split('-').collect();
        let word = |part: &&str| part.len() == 4 && part.bytes().all(|b| b.is_ascii_alphanumeric());
        let valid = parts.len() == 3 && parts.iter().all(word);
        return valid.then(|| format!("GHSA-{}", rest.to_ascii_lowercase()));
    }
    let known = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '.' | '_');
    let (database, rest) = text.split_once('-')?;
    let named = !database.contains(|c: char| c.is_ascii_lowercase())
        || database.eq_ignore_ascii_case("openSUSE");
    let dated = rest
        .split_once('-')
        .is_some_and(|(year, _)| year.len() == 4 && digits(year));
    let letters = OF_LETTERS
        .iter()
        .any(|name| name.eq_ignore_ascii_case(database));
    let valid = text.chars().all(known)
        && database.starts_with(|c: char| c.is_ascii_alphabetic())
        && rest.split('-').all(|part| !part.is_empty())
        && (letters || ((named || dated) && rest.contains(|c: char| c.is_ascii_digit())));
    valid.then(|| text.to_owned())
}

/// NOTE: SBOMs name a Java package without its group, so `group:artifact` would find nothing: refused.
fn package(name: &str, version: &str) -> Option<Asked> {
    let (name, version) = (name.trim(), version.trim());
    let scoped = name.strip_prefix('@').unwrap_or(name);
    let grouped = scoped.replace("::", "").contains(':');
    if scoped.is_empty() || scoped.contains('@') || grouped {
        return None;
    }
    let refused = |c: char| c.is_whitespace() || "<>=≤≥^|,[".contains(c);
    if version.is_empty()
        || version.contains(refused)
        || version.starts_with(['~', '!'])
        || version.ends_with(['+', '.'])
    {
        return None;
    }
    let range = [".x", ".X", ".*"];
    let version = match range.iter().find_map(|end| version.strip_suffix(end)) {
        Some(prefix) => {
            let number = without_v(prefix).starts_with(|c: char| c.is_ascii_digit());
            Version::Prefix(number.then(|| prefix.to_owned())?)
        }
        None => Version::Exact(version.to_owned()),
    };
    let (Version::Exact(text) | Version::Prefix(text)) = &version;
    let wildcard = |part: &str| part.is_empty() || part.eq_ignore_ascii_case("x");
    if text.contains('*') || text.split('.').any(wildcard) {
        return None;
    }
    Some(Asked {
        name: name.to_owned(),
        version,
    })
}

fn without_v(version: &str) -> &str {
    let rest = version.strip_prefix(['v', 'V']).unwrap_or(version);
    if rest.starts_with(|c: char| c.is_ascii_digit()) {
        rest
    } else {
        version
    }
}

/// The version without its epoch (`1:3.0.7` in a deb or rpm).
fn without_epoch(version: &str) -> &str {
    match version.split_once(':') {
        Some((epoch, rest)) if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) => {
            rest
        }
        _ => version,
    }
}

impl Asked {
    /// Whether a package of an SBOM has the asked name: in any case, a Python name in its normal form.
    pub fn names(&self, name: &str, package_type: &str) -> bool {
        name.to_lowercase() == self.name.to_lowercase()
            || (package_type == "python" && match_key(name) == match_key(&self.name))
    }

    /// Whether `version` is asked for, with or without its epoch and a leading `v`.
    pub fn covers(&self, version: &str) -> bool {
        let whole = without_v(version);
        let short = without_v(without_epoch(version));
        match &self.version {
            Version::Exact(asked) => {
                let asked = without_v(asked);
                asked.eq_ignore_ascii_case(whole) || asked.eq_ignore_ascii_case(short)
            }
            Version::Prefix(prefix) => {
                // `1.x` must not match the epoch of `1:3.0.7`.
                let version = if prefix.contains(':') { whole } else { short };
                version
                    .strip_prefix(without_v(prefix))
                    .is_some_and(|rest| !rest.starts_with(|next: char| next.is_ascii_digit()))
            }
        }
    }
}

#[cfg(test)]
mod tests;
