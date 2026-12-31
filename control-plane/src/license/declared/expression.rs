//! Declared SPDX expressions in place of the licences that Grant splits them into: it drops the operator of
//! `MIT OR GPL-3.0-only`.

use super::PackageLicense;
use crate::license::grant::Detected;

/// Grant's licences with each declared expression in place of its parts. Grant decides which licences count:
/// an expression with a part that it did not find is dropped, and what Grant says stays.
pub fn licenses(detected: &[&Detected], declared: &[&str]) -> Vec<PackageLicense> {
    let (expressions, single): (Vec<&str>, Vec<&str>) =
        declared.iter().partition(|text| has_operator(text));
    let single: Vec<String> = single.iter().map(|text| comparable(text)).collect();
    let mut covered = vec![false; detected.len()];
    let mut licenses = Vec::new();
    for expression in expressions {
        let mut parts = Vec::new();
        let leaves = leaves(expression);
        let complete = leaves.iter().all(|leaf| {
            let leaf = comparable(leaf);
            let before = parts.len();
            parts.extend(
                (0..)
                    .zip(detected)
                    .filter(|(_, license)| comparable(&license.value) == leaf)
                    .map(|(at, _): (usize, _)| at),
            );
            parts.len() > before
        });
        // Operators alone are no expression.
        if leaves.is_empty() || !complete {
            continue;
        }
        let mut spdx = true;
        for at in parts {
            spdx &= detected.get(at).is_some_and(|license| license.spdx);
            if let Some(covered) = covered.get_mut(at) {
                *covered = true;
            }
        }
        licenses.push(PackageLicense {
            value: expression.to_owned(),
            spdx,
        });
    }
    let kept = detected
        .iter()
        .zip(covered)
        .filter(|(license, covered)| !covered || single.contains(&comparable(&license.value)));
    licenses.extend(kept.map(|(license, _)| PackageLicense {
        value: license.value.clone(),
        spdx: license.spdx,
    }));
    // Postgres text and jsonb refuse a NUL byte.
    for license in &mut licenses {
        license.value = license.value.replace('\0', "");
    }
    licenses.retain(|license| !license.value.trim().is_empty());
    licenses
}

fn is_operator(token: &str) -> bool {
    matches!(token, "AND" | "OR")
}

fn tokens(expression: &str) -> impl Iterator<Item = &str> {
    expression
        .split(|c: char| c.is_whitespace() || c == '(' || c == ')')
        .filter(|token| !token.is_empty())
}

fn has_operator(expression: &str) -> bool {
    tokens(expression).any(is_operator)
}

/// The parts between the operators and brackets; `X WITH E` is one part.
fn leaves(expression: &str) -> Vec<String> {
    let tokens: Vec<&str> = tokens(expression).collect();
    tokens
        .split(|token| is_operator(token))
        .filter(|leaf| !leaf.is_empty())
        .map(|leaf| leaf.join(" "))
        .collect()
}

/// A licence ID without what Grant and a declaration write in two ways: the case and `+` or `-or-later`.
fn comparable(license: &str) -> String {
    let lower = license.trim().to_lowercase();
    let (id, exception) = match lower.split_once(" with ") {
        Some((id, exception)) => (id, Some(exception)),
        None => (lower.as_str(), None),
    };
    let id = id
        .strip_suffix('+')
        .or_else(|| id.strip_suffix("-or-later"))
        .unwrap_or(id);
    match exception {
        Some(exception) => format!("{id} with {exception}"),
        None => id.to_owned(),
    }
}
