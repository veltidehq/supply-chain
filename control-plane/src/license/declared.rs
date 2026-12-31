//! Grant's licences on the packages of the stored SBOM, named as the package index names them, with the
//! declared expressions that Grant splits (`expression`); of a direct reading also what only one of both has.

mod expression;

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use super::{
    Error,
    grant::{Detected, Finding},
};
use crate::inventory::{SbomPackage, storable};
use expression::licenses;

/// One licence or expression of a package; `spdx` when each licence in it is in the SPDX list.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct PackageLicense {
    pub value: String,
    pub spdx: bool,
}

/// One distinct package with its licences, sorted: as the packages list has it, or found only by a direct reading.
#[derive(Debug, PartialEq, Eq)]
pub struct Row {
    pub name: String,
    pub version: String,
    pub package_type: String,
    /// `""` when the package has none.
    pub purl: String,
    pub licenses: Vec<PackageLicense>,
    /// False: Grant left it out, so its licences are unknown.
    pub listed: bool,
    pub in_sbom: bool,
}

impl Row {
    /// No licence (also of a package that Grant left out), or one that is not in the SPDX list.
    pub fn unknown(&self) -> bool {
        self.licenses.is_empty() || self.licenses.iter().any(|license| !license.spdx)
    }
}

#[derive(Deserialize)]
struct Document {
    #[serde(default)]
    artifacts: Vec<Listed>,
}

#[derive(Deserialize)]
struct Listed {
    #[serde(flatten)]
    package: SbomPackage,
    licenses: Option<Vec<Declared>>,
    /// The group in a Java package's metadata; the rest of it is dropped, since it is most of a large SBOM.
    #[serde(default, rename = "metadata", deserialize_with = "java_group")]
    group: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Declared {
    #[serde(default)]
    value: String,
    #[serde(default)]
    spdx_expression: String,
}

impl Declared {
    fn text(&self) -> &str {
        if self.spdx_expression.is_empty() {
            &self.value
        } else {
            &self.spdx_expression
        }
    }
}

/// Type, name and version: what an SBOM entry and a finding both name.
type Key<'a> = (&'a str, &'a str, &'a str);

/// The packages of the SBOM with their licences; Err when Grant left one out, which is never "no licence".
pub fn rows(sbom: &[u8], findings: &[Finding]) -> Result<Vec<Row>, Error> {
    let joined = join(sbom, findings)?;
    if joined.missing > 0 {
        return Err(Error::LeftOut {
            missing: joined.missing,
            total: joined.total,
        });
    }
    Ok(joined.rows)
}

/// As `rows`, for a reading of the image or the files themselves: a package that Grant left out stays, not
/// `listed`, and one that only Grant found is there, not `in_sbom`.
pub fn direct_rows(sbom: &[u8], findings: &[Finding]) -> Result<Vec<Row>, Error> {
    let joined = join(sbom, findings)?;
    Ok(joined.rows.into_iter().chain(joined.extra).collect())
}

struct Join {
    /// One for each distinct package of the SBOM.
    rows: Vec<Row>,
    /// One for each package that only Grant found.
    extra: Vec<Row>,
    /// The entries of the SBOM, and those that Grant left out.
    total: usize,
    missing: usize,
}

/// Name, version, type and purl: one distinct package.
type Distinct = (String, String, String, String);

fn join(sbom: &[u8], findings: &[Finding]) -> Result<Join, Error> {
    let document: Document = serde_json::from_slice(sbom).map_err(Error::Sbom)?;
    let mut found: HashMap<Key<'_>, Vec<&Finding>> = HashMap::new();
    for finding in findings {
        let key = (
            finding.package_type.as_str(),
            finding.name.as_str(),
            finding.version.as_str(),
        );
        found.entry(key).or_default().push(finding);
    }
    let mut same: HashMap<Key<'_>, Vec<(&Listed, SbomPackage)>> = HashMap::new();
    let (mut total, mut missing) = (0, 0);
    let mut rows: BTreeMap<Distinct, (bool, BTreeMap<String, bool>)> = BTreeMap::new();
    for listed in &document.artifacts {
        let Some(package) = storable(&listed.package) else {
            continue;
        };
        total += 1;
        let key = key(&listed.package);
        if found.contains_key(&key) {
            same.entry(key).or_default().push((listed, package));
        } else {
            missing += 1;
            rows.entry(distinct(package)).or_default();
        }
    }
    let known: HashSet<Key<'_>> = same.keys().copied().collect();
    for (key, entries) in same {
        let findings = found.get(&key).map(Vec::as_slice).unwrap_or_default();
        for (package, licenses) in of_one_key(entries, findings) {
            let (listed, row) = rows.entry(distinct(package)).or_default();
            *listed = true;
            merge(row, licenses);
        }
    }
    let mut extra: BTreeMap<Distinct, (bool, BTreeMap<String, bool>)> = BTreeMap::new();
    for (key, findings) in found.iter().filter(|(key, _)| !known.contains(*key)) {
        let (package_type, name, version) = *key;
        let package = storable(&SbomPackage {
            name: name.to_owned(),
            version: version.to_owned(),
            package_type: package_type.to_owned(),
            purl: None,
        });
        let Some(package) = package else { continue };
        let detected: Vec<&Detected> = findings.iter().flat_map(|one| &one.licenses).collect();
        let (listed, row) = extra.entry(distinct(package)).or_default();
        *listed = true;
        merge(row, licenses(&detected, &[]));
    }
    Ok(Join {
        rows: rows.into_iter().map(|row| shown(row, true)).collect(),
        extra: extra.into_iter().map(|row| shown(row, false)).collect(),
        total,
        missing,
    })
}

fn distinct(package: SbomPackage) -> Distinct {
    (
        package.name,
        package.version,
        package.package_type,
        package.purl.unwrap_or_default(),
    )
}

fn merge(row: &mut BTreeMap<String, bool>, licenses: Vec<PackageLicense>) {
    for license in licenses {
        *row.entry(license.value).or_insert(true) &= license.spdx;
    }
}

fn shown(row: (Distinct, (bool, BTreeMap<String, bool>)), in_sbom: bool) -> Row {
    let ((name, version, package_type, purl), (listed, licenses)) = row;
    Row {
        name,
        version,
        package_type,
        purl,
        licenses: licenses
            .into_iter()
            .map(|(value, spdx)| PackageLicense { value, spdx })
            .collect(),
        listed,
        in_sbom,
    }
}

fn key(package: &SbomPackage) -> Key<'_> {
    (&package.package_type, &package.name, &package.version)
}

/// The Java group whose finding an entry has; None when it has all findings of its key.
type Fit = Option<Option<String>>;

/// The licences of the entries with one type, name and version. Grant has more than one finding for them only
/// when their Java groups differ; an entry whose group none of them has gets the licences of all.
fn of_one_key(
    entries: Vec<(&Listed, SbomPackage)>,
    findings: &[&Finding],
) -> Vec<(SbomPackage, Vec<PackageLicense>)> {
    let fit = |listed: &Listed| -> Fit {
        let group = (findings.len() > 1).then(|| group(listed))?;
        let fits = findings.iter().any(|finding| finding.group == group);
        fits.then_some(group)
    };
    let entries: Vec<(&Listed, SbomPackage, Fit)> = entries
        .into_iter()
        .map(|(listed, package)| (listed, package, fit(listed)))
        .collect();
    let mut by_fit: HashMap<&Fit, Vec<PackageLicense>> = HashMap::new();
    for (_, _, wanted) in &entries {
        by_fit.entry(wanted).or_insert_with(|| {
            let within = |group: &Option<String>| wanted.as_ref().is_none_or(|own| own == group);
            let detected: Vec<&Detected> = findings
                .iter()
                .filter(|finding| within(&finding.group))
                .flat_map(|finding| &finding.licenses)
                .collect();
            let declared: Vec<&str> = entries
                .iter()
                .filter(|(_, _, other)| wanted.is_none() || other == wanted)
                .flat_map(|(listed, ..)| listed.licenses.iter().flatten())
                .map(Declared::text)
                .collect();
            licenses(&detected, &declared)
        });
    }
    let licenses: Vec<Vec<PackageLicense>> = entries
        .iter()
        .map(|(_, _, fit)| by_fit.get(fit).cloned().unwrap_or_default())
        .collect();
    entries
        .into_iter()
        .map(|(_, package, _)| package)
        .zip(licenses)
        .collect()
}

/// The group in the metadata, in the order in which Grant looks for it; its shape varies by package type.
fn java_group<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Option<String>, D::Error> {
    let metadata = <serde_json::Value as Deserialize>::deserialize(from)?;
    Ok(["/pomProperties/groupId", "/pomProject/groupId"]
        .iter()
        .filter_map(|path| metadata.pointer(path)?.as_str())
        .find(|group| !group.is_empty())
        .map(str::to_owned))
}

/// The Java group of an SBOM entry: of its metadata, else of its purl.
fn group(listed: &Listed) -> Option<String> {
    let of_purl = || namespace(listed.package.purl.as_deref()?).map(str::to_owned);
    listed.group.clone().or_else(of_purl)
}

/// `org.a` of `pkg:maven/org.a/jar@1.0`.
fn namespace(purl: &str) -> Option<&str> {
    let (_, path) = purl.strip_prefix("pkg:")?.split_once('/')?;
    let path = path.split(['@', '?', '#']).next()?;
    path.rsplit_once('/').map(|(namespace, _)| namespace)
}

#[cfg(test)]
mod tests;
