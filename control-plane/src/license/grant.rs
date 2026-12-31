//! Grant's one fixed call for a stored SBOM, and the licences per package that Supply Chain reads from its output.

use std::path::Path;

use serde::Deserialize;

use super::Error;
use crate::tools;

/// The files in the run folder, which is Grant's working folder; its argv names only these.
pub const SBOM_FILE: &str = "sbom.json";
pub const CONFIG_FILE: &str = "grant.yaml";
/// NOTE: the empty allow list denies each licence, and only then does Grant list every licence of a package.
/// Its decisions are not used.
pub const CONFIG: &str = "allow: []\nrequire-license: false\nrequire-known-license: false\n\
     ignore-concluded-licenses: false\n";
/// The longest failure reason kept: Grant's last words name its failure.
const REASON_LIMIT: usize = 500;
/// Debug lines that name no failure: `-v` is needed, since without it Grant gives no reason at all.
const NOISE: [&str; 2] = ["config file: ", "unable to get license by ID: "];

/// One licence as Grant gives it; `spdx` when it is in the SPDX list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detected {
    pub value: String,
    pub spdx: bool,
}

/// The licences of the packages with one type, group, name and version, which Grant merges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub name: String,
    /// Java packages only.
    pub group: Option<String>,
    pub package_type: String,
    pub version: String,
    pub licenses: Vec<Detected>,
}

/// What one run yields.
#[derive(Debug)]
pub struct Evaluated {
    pub grant_version: String,
    pub findings: Vec<Finding>,
}

#[derive(Deserialize)]
struct Document {
    #[serde(default)]
    version: String,
    run: Run,
}

#[derive(Deserialize)]
struct Run {
    targets: Vec<Target>,
}

#[derive(Deserialize)]
struct Target {
    evaluation: Evaluation,
}

#[derive(Deserialize)]
struct Evaluation {
    status: String,
    findings: Findings,
}

#[derive(Deserialize)]
struct Findings {
    // Go writes an empty list as null in some places.
    packages: Option<Vec<Package>>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    group: Option<String>,
    #[serde(rename = "type", default)]
    package_type: String,
    #[serde(default)]
    version: String,
    licenses: Option<Vec<License>>,
}

/// `name` is set only for a licence that is not in the SPDX list.
#[derive(Deserialize)]
struct License {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
}

/// Grant's argv and its whole environment: only the run folder varies, so no API field, SBOM value or
/// configuration file of the host can change the evaluation.
pub fn grant_call(folder: &Path) -> (Vec<String>, Vec<(String, String)>) {
    // `--dry-run`: a denied licence is no failure, while an SBOM that Grant cannot read still is one.
    let args = [
        "check",
        SBOM_FILE,
        "-c",
        CONFIG_FILE,
        "-o",
        "json",
        "--dry-run",
        "-v",
    ]
    .map(str::to_owned)
    .to_vec();
    let home = folder.display().to_string();
    let env = [
        ("HOME", home.clone()),
        ("TMPDIR", home.clone()),
        ("XDG_CONFIG_HOME", home.clone()),
        ("XDG_CONFIG_DIRS", home),
        ("GOMAXPROCS", "1".to_owned()),
    ]
    .map(|(name, value)| (name.to_owned(), value))
    .to_vec();
    (args, env)
}

/// The Grant version and its findings, in Grant's random order.
pub fn parse(bytes: &[u8]) -> Result<Evaluated, Error> {
    let document: Document = serde_json::from_slice(bytes).map_err(Error::Json)?;
    let grant_version = document.version.trim().to_owned();
    if grant_version.is_empty() {
        return Err(Error::Json(serde::de::Error::custom(
            "the output names no Grant version",
        )));
    }
    let evaluation = match <[Target; 1]>::try_from(document.run.targets) {
        Ok([target]) if target.evaluation.status != "error" => target.evaluation,
        _ => return Err(Error::Unread),
    };
    let packages = evaluation.findings.packages.unwrap_or_default();
    let findings = packages
        .into_iter()
        .map(|package| Finding {
            name: package.name,
            group: package.group.filter(|group| !group.is_empty()),
            package_type: package.package_type,
            version: package.version,
            licenses: (package.licenses.unwrap_or_default().into_iter())
                .map(detected)
                .collect(),
        })
        .collect();
    Ok(Evaluated {
        grant_version,
        findings,
    })
}

fn detected(license: License) -> Detected {
    if license.name.is_empty() {
        Detected {
            value: license.id,
            spdx: true,
        }
    } else {
        Detected {
            value: license.name,
            spdx: false,
        }
    }
}

/// A Grant failure whose stderr is the same on every attempt with the same cause: without Grant's debug
/// noise, cut to its last 500 bytes. Grant gets no secret, so nothing else is redacted.
pub fn redact(error: tools::Error, folder: &Path) -> tools::Error {
    let tools::Error::Exit { code, stderr } = error else {
        return error;
    };
    let steady = tools::steady(&stderr, folder).replace('\0', "");
    let words: Vec<&str> = steady
        .lines()
        .map(|line| line.strip_prefix("DEBUG ").unwrap_or(line).trim_end())
        .filter(|line| !line.is_empty() && !NOISE.iter().any(|noise| line.starts_with(noise)))
        .collect();
    let words = words.join("\n");
    let from = (words.len().saturating_sub(REASON_LIMIT)..=words.len())
        .find(|at| words.is_char_boundary(*at))
        .unwrap_or(words.len());
    tools::Error::Exit {
        code,
        stderr: words.get(from..).unwrap_or_default().to_owned(),
    }
}

#[cfg(test)]
mod tests;
