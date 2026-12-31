//! Tests of Grant's call for an image: credentials only in the environment, no reason lost, and no HTTP that
//! Grant does not speak.

use super::*;
use crate::{
    license::{direct, grant::redact, reason},
    tools::{self, RunFolder},
};

fn access(authority: &str, http: bool, auth: RegistryAuth) -> PullAccess {
    PullAccess {
        authority: authority.to_owned(),
        http,
        auth,
    }
}

fn folder() -> RunFolder {
    RunFolder::create(&std::env::temp_dir(), "supply-chain-grant-test-").unwrap()
}

/// A credential made at run time, so no password is a literal in the source (CodeQL).
fn secret() -> String {
    format!("s3cr3t-{}", uuid::Uuid::now_v7().simple())
}

#[test]
fn the_credentials_are_only_in_the_environment() {
    let (folder, password) = (folder(), secret());
    let auth = RegistryAuth::Basic("reader".to_owned(), password.clone());
    let from = access("registry.example:5000", false, auth);
    let digest = format!("sha256:{}", "a".repeat(64));
    let (target, env) = image_call(&from, "team/app", &digest, folder.path()).unwrap();
    assert_eq!(
        target,
        format!("registry:registry.example:5000/team/app@{digest}")
    );
    let docker = folder.path().join("docker");
    let header = basic_header_value("reader", &password);
    assert_eq!(
        env,
        [
            ("DOCKER_CONFIG".to_owned(), docker.display().to_string()),
            (
                "DOCKER_AUTH_CONFIG".to_owned(),
                format!(r#"{{"auths":{{"registry.example:5000":{{"auth":"{header}"}}}}}}"#)
            ),
        ]
    );
    let files: Vec<_> = std::fs::read_dir(&docker)
        .unwrap()
        .flatten()
        .map(|file| std::fs::read_to_string(file.path()).unwrap())
        .collect();
    assert_eq!(files, ["{}"]);
}

#[test]
fn an_anonymous_registry_gets_no_credentials_and_a_token_is_refused() {
    let folder = folder();
    let anonymous = access("ghcr.io", false, RegistryAuth::Anonymous);
    let (_, env) = image_call(&anonymous, "a", "sha256:b", folder.path()).unwrap();
    let names: Vec<&str> = env.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["DOCKER_CONFIG"]);

    let folder = self::folder();
    let token = access("ghcr.io", false, RegistryAuth::Bearer(secret()));
    let refused = image_call(&token, "a", "sha256:b", folder.path()).unwrap_err();
    assert!(reason(&refused).contains("cannot use a registry token"));
}

#[test]
fn plain_http_needs_a_name_that_grant_speaks_http_to() {
    for local in [
        "localhost:5000",
        "127.0.0.1:5000",
        "10.1.2.3",
        "192.168.0.7:80",
        "zot.registry.svc.cluster.local:5000",
    ] {
        assert!(speaks_http(local), "{local}");
    }
    for public in [
        "registry.example",
        "zot:5000",
        "8.8.8.8:5000",
        "localhost.example",
    ] {
        assert!(!speaks_http(public), "{public}");
    }
    let folder = folder();
    let public = access("registry.example", true, RegistryAuth::Anonymous);
    let refused = image_call(&public, "a", "sha256:b", folder.path()).unwrap_err();
    assert_eq!(
        reason(&refused),
        "Grant reads images over HTTPS only, and registry.example answers plain HTTP. Choose the stored SBOM \
         as the source of licences for this connection"
    );
}

#[test]
fn a_failure_has_no_secret_and_an_empty_one_says_so() {
    let (folder, password) = (folder(), secret());
    let exit = |stderr: &str| {
        let error = tools::Error::Exit {
            code: Some(1),
            stderr: stderr.to_owned(),
        };
        let secrets = [password.clone()];
        let ran = Err(Error::Tool(redact(error, &secrets, folder.path())));
        reason(&direct(ran, "the image", b"{}").err().unwrap())
    };
    assert_eq!(
        exit("[0000] DEBUG config file: grant.yaml\n"),
        "Grant could not read the image and gave no reason"
    );
    assert_eq!(
        exit(&format!("ERROR no access with {password}")),
        "Grant exited with status 1: ERROR no access with [redacted]"
    );
}
