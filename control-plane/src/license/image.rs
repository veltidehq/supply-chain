//! Grant on an image in its registry (Story 7.2): the one call, with the credentials of the connection only in
//! its environment, and what Grant cannot do.

use std::{net::Ipv4Addr, path::Path};

use oci_client::secrets::RegistryAuth;
use serde_json::json;

use super::Error;
use crate::inventory::{PullAccess, basic_header_value};

/// Grant's Docker configuration folder in the run folder: an empty one, so none of the host is read.
const DOCKER_FOLDER: &str = "docker";

/// Grant's target for the image `digest`, and the two Docker variables that it needs beside its fixed ones.
pub fn image_call(
    access: &PullAccess,
    repository: &str,
    digest: &str,
    folder: &Path,
) -> Result<(String, Vec<(String, String)>), Error> {
    if access.http && !speaks_http(&access.authority) {
        return Err(Error::HttpsOnly(access.authority.clone()));
    }
    let docker = folder.join(DOCKER_FOLDER);
    std::fs::create_dir(&docker).map_err(Error::RunFolder)?;
    std::fs::write(docker.join("config.json"), "{}").map_err(Error::RunFolder)?;
    let mut env = vec![("DOCKER_CONFIG".to_owned(), docker.display().to_string())];
    match &access.auth {
        RegistryAuth::Anonymous => {}
        RegistryAuth::Basic(user, password) => {
            let auth = basic_header_value(user, password);
            let config = json!({ "auths": { &access.authority: { "auth": auth } } });
            env.push(("DOCKER_AUTH_CONFIG".to_owned(), config.to_string()));
        }
        RegistryAuth::Bearer(_) => return Err(Error::Token),
    }
    let target = format!("registry:{}/{repository}@{digest}", access.authority);
    Ok((target, env))
}

/// Whether Grant tries plain HTTP for `authority`: it has no option for it, and its registry client
/// (go-containerregistry `Registry.Scheme`) does so only for these names.
fn speaks_http(authority: &str) -> bool {
    let host = authority.split(':').next().unwrap_or_default();
    let private = host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_private());
    private
        || authority.starts_with("localhost:")
        || host.ends_with(".local")
        || host.ends_with(".localhost")
        || authority.contains("127.0.0.1")
        || authority.contains("::1")
}

#[cfg(test)]
mod tests;
