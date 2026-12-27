//! One migrated database for each test run, which `Store::create` copies, so that not every test runs all migrations.
//! The tests of `supply-chain migrate` itself use `Database::create` and never a copy.

use serde::{Deserialize, Serialize};
use sqlx::{
    AssertSqlSafe, ConnectOptions, PgConnection, PgPool, query as sql, query_as, query_scalar,
};
use std::time::UNIX_EPOCH;

use super::{
    TestResult,
    database::{Database, MIGRATE_LIMIT, Missing},
    nanos,
    s3_stub::S3Stub,
};

/// The template of this build and month, and its logins when it exists.
/// The month is in the name, because `migrate` makes the partitions of the months ahead.
const FIND: &str = "SELECT t.name, shobj_description(d.oid, 'pg_database') \
     FROM (SELECT $1 || to_char(now(), '_YYYYMM') AS name) t LEFT JOIN pg_database d ON d.datname = t.name";
/// Each test is a process of its own, so the database server holds the lock.
const BUILD_LOCK: &str = "SELECT pg_advisory_lock(hashtext('supply-chain test template'))";

/// The two logins of the template and of each copy. No test may change them: roles belong to the whole server.
#[derive(Clone, Deserialize, Serialize)]
pub struct Logins {
    pub owner: String,
    pub app: String,
    pub owner_password: String,
    pub app_password: String,
}

/// A new migrated database for one test.
pub async fn copy(superuser: &PgPool, label: &str) -> TestResult<Database> {
    let mut connection = superuser.acquire().await?;
    let (template, logins) = match find(&mut connection).await? {
        (name, Some(logins)) => (name, logins),
        (_, None) => build(superuser).await?,
    };
    let name = format!("{label}_{}_{}_db", std::process::id(), nanos());
    let create = format!(
        r#"CREATE DATABASE "{name}" TEMPLATE "{template}" OWNER "{}""#,
        logins.owner
    );
    sql(AssertSqlSafe(create)).execute(&mut *connection).await?;
    let database = Database::of(superuser, name, logins);
    // NOTE: a copy has the rights of everything in the template, but not those on the database itself.
    let revoke = format!(
        r#"REVOKE TEMPORARY ON DATABASE "{}" FROM PUBLIC"#,
        database.name
    );
    sql(AssertSqlSafe(revoke)).execute(&mut *connection).await?;
    Ok(database)
}

async fn find(connection: &mut PgConnection) -> TestResult<(String, Option<Logins>)> {
    // Another build of the binary can have other migrations.
    let binary = std::fs::metadata(env!("CARGO_BIN_EXE_supply-chain"))?;
    let built = binary.modified()?.duration_since(UNIX_EPOCH)?.as_nanos();
    let (name, logins): (String, Option<String>) = query_as(FIND)
        .bind(format!("template_{built}_{}", binary.len()))
        .fetch_one(connection)
        .await?;
    let logins = logins.map(|text| serde_json::from_str(&text)).transpose()?;
    Ok((name, logins))
}

/// Migrates the template one time; the other tests wait for it.
async fn build(superuser: &PgPool) -> TestResult<(String, Logins)> {
    // An advisory lock belongs to one database, and each test has its own: all of them can use `postgres`.
    let server = (*superuser.connect_options()).clone().database("postgres");
    let mut connection = server.connect().await?;
    sql(BUILD_LOCK).execute(&mut connection).await?;
    let (name, found) = find(&mut connection).await?;
    if let Some(logins) = found {
        return Ok((name, logins));
    }
    let database = Database::create(superuser, "template", Missing::Nothing).await?;
    let store = S3Stub::start(true)?;
    let run = database
        .owner_settings(&store.endpoint())
        .migrate("30s", MIGRATE_LIMIT)?;
    assert_eq!(run.code, Some(0), "migrate:\n{}", run.output);
    let logins = database.logins();
    let quoted: String = query_scalar("SELECT quote_literal($1)")
        .bind(serde_json::to_string(&logins)?)
        .fetch_one(&mut connection)
        .await?;
    // The new name comes last, so no test finds a template that is not ready.
    for statement in [
        format!(r#"COMMENT ON DATABASE "{}" IS {quoted}"#, database.name),
        // A copy fails while another session uses the template.
        format!(
            r#"ALTER DATABASE "{}" ALLOW_CONNECTIONS false"#,
            database.name
        ),
        format!(r#"ALTER DATABASE "{}" RENAME TO "{name}""#, database.name),
    ] {
        sql(AssertSqlSafe(statement))
            .execute(&mut connection)
            .await?;
    }
    Ok((name, logins))
}
