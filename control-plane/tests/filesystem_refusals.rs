//! Story 7.2 tests (`test-db` step, served binary, a fake Syft and the pinned Grant behind a switch): a refused or
//! failed upload of a filesystem archive stores nothing.

use crate::blackbox::{
    TestResult,
    auth::COOKIE,
    becomes_true,
    database::Store,
    feed_archives::tar_gz,
    filesystem::{UPLOADS, build_output, left_in, upload},
    license::{GrantSwitch, SBOM, prints},
    sbom::FakeSyft,
    scan::FakeGrype,
};
use sqlx::{PgConnection, PgPool, query_as};
use std::time::Duration;

/// A tar.gz with one entry whose path or link target is written raw, as the tar crate's builder refuses it.
fn raw_tar_gz(path: &str, link: Option<&str>) -> TestResult<Vec<u8>> {
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    let mut header = tar::Header::new_gnu();
    header.as_old_mut().name[..path.len()].copy_from_slice(path.as_bytes());
    header.set_size(0);
    header.set_mode(0o644);
    if let Some(target) = link {
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_link_name(target)?;
    }
    header.set_cksum();
    builder.append(&header, std::io::empty())?;
    Ok(builder.into_inner()?.finish()?)
}

/// What an upload could have stored: connections, software, and ledger entries of software.
async fn stored(sql: &mut PgConnection) -> TestResult<(i64, i64, i64)> {
    Ok(query_as(
        "SELECT (SELECT count(*) FROM inventory.connections), (SELECT count(*) FROM inventory.artifacts), \
         (SELECT count(*) FROM evidence.ledger WHERE subject LIKE 'artifact:%')",
    )
    .fetch_one(sql)
    .await?)
}

#[sqlx::test(migrations = false)]
async fn a_refused_or_failed_upload_stores_nothing(superuser: PgPool) -> TestResult {
    let mut store = Store::create(&superuser, "uploadrefused").await?;
    let (grype, syft, grant) = (FakeGrype::new()?, FakeSyft::new("")?, GrantSwitch::new()?);
    prints(&syft, SBOM)?;
    store.settings.serve_env.extend(grype.env());
    store.settings.serve_env.extend([
        grant.env(),
        (
            "SUPPLY_CHAIN_TEST_SYFT",
            Some(syft.path.display().to_string()),
        ),
        (
            "SUPPLY_CHAIN_FILESYSTEM_UPLOAD_LIMIT",
            Some("4Ki".to_owned()),
        ),
    ]);
    let server = store.settings.serve()?;
    let analyst = store.session_for("analyst").await?;
    let auditor = store.session_for("auditor").await?;
    let instance = server.get("/api/v1/instance")?.json()?;
    assert_eq!(instance["filesystem_upload_limit_bytes"], 4096);
    let good = tar_gz(&build_output("1"))?;
    let refused =
        |session: &str, query: &str, archive: &[u8]| -> TestResult<(u16, String, String)> {
            let answer = upload(&server, session, query, archive)?;
            let (code, message) = answer.error()?;
            Ok((answer.status, code, message))
        };

    let (status, code, _) = refused(&auditor, "name=a", &good)?;
    assert_eq!((status, code.as_str()), (403, "forbidden"));
    let cookie = format!("{COOKIE}={analyst}");
    let typed = [
        ("Cookie", cookie.as_str()),
        ("Content-Type", "application/json"),
    ];
    let answer = server.send("POST", &format!("{UPLOADS}?name=a"), &typed, "{}")?;
    assert_eq!(answer.status, 415, "{}", answer.body);
    for query in ["", "version=1", "name=", "name=-o", "name=a&version=a%20b"] {
        let (status, code, _) = refused(&analyst, query, &good)?;
        assert_eq!((status, code.as_str()), (400, "invalid_request"), "{query}");
    }

    // Declared, and only measured.
    let large = vec![0_u8; 4097];
    let (status, code, message) = refused(&analyst, "name=a", &large)?;
    assert_eq!((status, code.as_str()), (413, "payload_too_large"));
    assert_eq!(message, "The archive is larger than 4096 bytes.");
    let octets = [
        ("Cookie", cookie.as_str()),
        ("Content-Type", "application/octet-stream"),
    ];
    let chunked = server.send_chunked("POST", &format!("{UPLOADS}?name=a"), &octets, &large)?;
    assert_eq!(chunked.status, 413, "{}", chunked.body);

    let zeros = [("zeros".to_owned(), "0".repeat(4 * 4096 + 1))];
    for (archive, named) in [
        (raw_tar_gz("../evil", None)?, "../evil"),
        (raw_tar_gz("/etc/passwd", None)?, "/etc/passwd"),
        (
            raw_tar_gz("bin/sh", Some("/bin/busybox"))?,
            "bin/sh -> /bin/busybox",
        ),
        (raw_tar_gz("a/up", Some("../../out"))?, "a/up -> ../../out"),
        (tar_gz(&zeros)?, "16384 bytes"),
        (
            b"7z\xbc\xaf no archive".to_vec(),
            "not a .tar, .tar.gz or .zip",
        ),
    ] {
        let (status, code, message) = refused(&analyst, "name=a", &archive)?;
        assert_eq!(
            (status, code.as_str()),
            (400, "archive_refused"),
            "{message}"
        );
        assert!(message.contains(named), "{named}: {message}");
    }

    // A tool that fails gives its reason, for a new upload of the same archive.
    grant.set("fail", Some("[0000] DEBUG config file: grant.yaml\n"))?;
    let (status, code, message) = refused(&analyst, "name=a", &good)?;
    assert_eq!((status, code.as_str()), (500, "evaluation_failed"));
    assert!(
        message.contains("Grant could not read the unpacked archive and gave no reason"),
        "{message}"
    );
    grant.set("fail", None)?;

    // One at a time: the first has sent its head only.
    let mut first = server.open("POST", &format!("{UPLOADS}?name=first"), &octets, 10)?;
    std::io::Write::write_all(&mut first, b"1")?;
    // Its run folder shows that it holds the slot; a request before that could take the slot itself.
    let holds = becomes_true(
        Duration::from_secs(30),
        || Ok(!left_in(&server)?.is_empty()),
    )?;
    assert!(holds, "{}", server.log());
    let (status, code, _) = refused(&analyst, "name=a", b"no archive")?;
    assert_eq!((status, code.as_str()), (409, "upload_running"));
    drop(first);
    let free = becomes_true(Duration::from_secs(30), || {
        Ok(refused(&analyst, "name=a", b"no archive")?.0 == 400)
    })?;
    assert!(free, "a cut upload frees the slot: {}", server.log());

    let mut sql = store.sql().await?;
    assert_eq!(stored(&mut sql).await?, (0, 0, 0));
    assert_eq!(left_in(&server)?, Vec::<String>::new());
    let answer = upload(&server, &analyst, "name=a", &good)?;
    assert_eq!(answer.status, 201, "{}", answer.body);
    Ok(())
}
