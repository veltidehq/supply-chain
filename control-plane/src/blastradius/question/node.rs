//! The four exact forms of a node of the Exposure map (Story 6.6): `software:<name>@<digest>`,
//! `package:<type>/<name>@<version>`, `vulnerability:<ID>` and `place:<cluster>/<namespace>/<kind>/<workload>`.
//! A form never widens: no other type, case, version or digest.

use supply_chain_httpapi::models::BlastRadiusPlace;

use super::{Question, digest_of, vulnerability};

/// The digest of an image or of a package archive, and the name that the asked node has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    pub digest: String,
    /// Another source can have the same digest under another name: this one comes first.
    pub name: Option<String>,
}

/// One package version of one type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exact {
    pub package_type: String,
    /// `<name>@<version>`: both can have an `@` of their own, so only a package says where it splits.
    text: String,
}

/// One workload, by the name of its cluster, which is unique.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Workload {
    pub cluster: String,
    pub namespace: String,
    pub kind: String,
    pub name: String,
}

/// The most `@` that a package form can split at: each one is a read of the graph.
const MOST_SPLITS: usize = 8;

/// The question of a form; None for text that is none, `Some(None)` for a form that is not valid.
pub fn parse(text: &str) -> Option<Option<Question>> {
    let (form, rest) = text.split_once(':')?;
    Some(match form {
        "software" => software(rest).map(Question::Digest),
        "package" => package(rest).map(Question::Exact),
        "vulnerability" => id(rest).map(Question::Vulnerability),
        "place" => place(rest).map(Question::Place),
        _ => return None,
    })
}

fn software(text: &str) -> Option<Fingerprint> {
    let (name, digest) = text.rsplit_once('@').filter(|(name, _)| !name.is_empty())?;
    let algorithms = [("sha256:", 64), ("sha512:", 128), ("sha1:", 40)];
    let digest =
        (algorithms.iter()).find_map(|(prefix, length)| digest_of(digest, prefix, *length))?;
    Some(Fingerprint {
        digest,
        name: Some(name.to_owned()),
    })
}

/// NOTE: an SBOM can have a package without a type or a version, and a click on it must still ask for it.
fn package(text: &str) -> Option<Exact> {
    let (package_type, text) = text.split_once('/')?;
    let exact = Exact {
        package_type: package_type.to_owned(),
        text: text.to_owned(),
    };
    let splits = exact.splits().count();
    (1..=MOST_SPLITS).contains(&splits).then_some(exact)
}

/// NOTE: the graph can have an ID of a database that a typed question does not know (`ECHO-ab12-cd34`).
fn id(text: &str) -> Option<String> {
    let known = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '.' | '_');
    let named = text.split_once('-').is_some_and(|(database, rest)| {
        !database.is_empty() && !rest.is_empty() && text.chars().all(known)
    });
    let usual = ["CVE-", "GHSA-"].iter().any(|prefix| {
        (text.get(..prefix.len())).is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    });
    vulnerability(text).or_else(|| (named && !usual).then(|| text.to_owned()))
}

fn place(text: &str) -> Option<Workload> {
    // Only the name of a cluster can have a `/`.
    let mut parts = text.rsplitn(4, '/').map(str::to_owned);
    let (name, kind, namespace) = (parts.next()?, parts.next()?, parts.next()?);
    let cluster = parts.next()?;
    let whole = [&cluster, &namespace, &kind, &name];
    (!whole.iter().any(|part| part.is_empty())).then_some(Workload {
        cluster,
        namespace,
        kind,
        name,
    })
}

impl Exact {
    /// Every name and version that the text can be.
    pub fn splits(&self) -> impl Iterator<Item = (&str, &str)> {
        (self.text.match_indices('@'))
            .filter(|(at, _)| *at > 0)
            .map(|(at, _)| (&self.text[..at], &self.text[at + 1..]))
    }

    pub fn is(&self, name: &str, version: &str, package_type: &str) -> bool {
        self.package_type == package_type && self.splits().any(|split| split == (name, version))
    }
}

impl Workload {
    pub fn is(&self, place: &BlastRadiusPlace) -> bool {
        self.cluster == place.cluster
            && self.namespace == place.namespace
            && self.kind == place.workload_kind
            && self.name == place.workload_name
    }
}
