//! Unit tests of the license job: Grant's one fixed call, the pins, the job options and the reasons.

use std::path::Path;

use super::{
    grant::{CONFIG, grant_call},
    *,
};

/// Whether the default policy finds an unknown licence in `row`.
pub fn unknown(row: &declared::Row) -> bool {
    let rules = policy::Rules::default();
    judge::Judge::new(&rules).package(&row.licenses).unknown
}

#[test]
fn grant_gets_one_fixed_call() {
    let (args, env) = grant_call("sbom.json", Path::new("/tmp/supply-chain-grant-run"));
    assert_eq!(
        args.join(" "),
        "check sbom.json -c grant.yaml -o json --dry-run -v"
    );
    // Only the run folder varies; no variable, file or value from elsewhere.
    let expected: Vec<(String, String)> = [
        ("HOME", "/tmp/supply-chain-grant-run"),
        ("TMPDIR", "/tmp/supply-chain-grant-run"),
        ("XDG_CONFIG_HOME", "/tmp/supply-chain-grant-run"),
        ("XDG_CONFIG_DIRS", "/tmp/supply-chain-grant-run"),
        ("GOMAXPROCS", "1"),
    ]
    .iter()
    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
    .collect();
    assert_eq!(env, expected);
    assert_eq!(
        CONFIG.lines().collect::<Vec<_>>(),
        [
            "allow: []",
            "require-license: false",
            "require-known-license: false",
            "ignore-concluded-licenses: false"
        ]
    );
}

#[test]
fn the_insert_options_pin_queue_uniqueness_and_attempts() {
    for (options, queue) in [
        (License::default_insert_opts(), QUEUE),
        (apply::ApplyPolicy::default_insert_opts(), apply::QUEUE),
    ] {
        assert_eq!(options.max_attempts(), Some(i32::from(i16::MAX)));
        assert_eq!(options.queue(), Some(queue));
        let unique = options.unique().unwrap();
        assert!(unique.by_args());
        assert!(
            !unique
                .by_state()
                .unwrap()
                .contains(&riverqueue::JobState::Completed)
        );
    }
}

/// The published checksums of the release (`grant_<version>_checksums.txt`), as mise.lock has them.
#[test]
fn the_images_have_the_pinned_grant_with_its_published_checksum() {
    let dockerfile = include_str!("../../Dockerfile");
    let lock = include_str!("../../../mise.lock");
    let pinned = include_str!("../../../mise.toml")
        .lines()
        .find_map(|line| line.strip_prefix(r#""github:anchore/grant" = ""#))
        .and_then(|rest| rest.strip_suffix('"'))
        .expect("mise.toml pins github:anchore/grant");
    assert!(
        dockerfile.contains(&format!("ARG GRANT_VERSION={pinned}\n")),
        "the control-plane image has Grant {pinned}"
    );
    for (platform, arch) in [("linux-x64", "amd64"), ("linux-arm64", "arm64")] {
        let sum = lock
            .split_once(&format!(
                "[tools.\"github:anchore/grant\".\"platforms.{platform}\"]\nchecksum = \"sha256:"
            ))
            .and_then(|(_, rest)| rest.get(..64))
            .expect("mise.lock has the checksum");
        let arg = format!("ARG GRANT_SHA256_{}={sum}\n", arch.to_uppercase());
        assert!(dockerfile.contains(&arg), "the image pins {arg}");
        assert!(
            lock.contains(&format!("grant_{pinned}_linux_{arch}.tar.gz")),
            "{arch}"
        );
    }
    for step in [
        "https://github.com/anchore/grant/releases/download/v${GRANT_VERSION}/$archive",
        "sha256sum -c /tmp/grant.sha256",
    ] {
        assert!(dockerfile.contains(step), "the image build has {step:?}");
    }
    let copies = dockerfile
        .matches("COPY --from=grant /usr/local/bin/grant /usr/local/bin/grant")
        .count();
    assert_eq!(copies, 2, "the dev and the runtime image have Grant");
}

#[test]
fn failures_read_plainly() {
    let exit = |stderr: &str| {
        reason(&Error::Tool(tools::Error::Exit {
            code: Some(1),
            stderr: stderr.to_owned(),
        }))
    };
    assert_eq!(exit("no SBOM"), "Grant exited with status 1: no SBOM");
    assert_eq!(exit(""), "Grant exited with status 1");
    assert_eq!(
        reason(&Error::Tool(tools::Error::TimedOut(SBOM_TIMEOUT))),
        "Grant timed out after 2 min and was killed"
    );
    assert_eq!(
        reason(&Error::Late(SBOM_DEADLINE)),
        "the licence evaluation did not finish within 3 min and was stopped"
    );
    assert_eq!(
        reason(&Error::LeftOut {
            missing: 2,
            total: 14
        }),
        "Grant left out 2 of the 14 packages of the SBOM"
    );
    let broken = || serde_json::from_str::<u8>("{").unwrap_err();
    assert!(
        reason(&Error::Json(broken())).starts_with("Grant's output is not a JSON licence result: ")
    );
    assert!(
        reason(&Error::Sbom(broken())).starts_with("the stored SBOM is not a syft-json SBOM: ")
    );
    let missing = std::io::Error::from(std::io::ErrorKind::NotFound);
    assert!(
        reason(&Error::Tool(tools::Error::Spawn(missing))).starts_with("Grant could not run: ")
    );
}
