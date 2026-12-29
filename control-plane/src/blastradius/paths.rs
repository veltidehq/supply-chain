//! The paths of the AGE graph, read with Cypher: which software contains an affected package, and where it
//! runs. The graph holds keys only; `store` and the other capabilities give the details.

use std::collections::{BTreeSet, HashMap};

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sqlx::{
    AssertSqlSafe, Encode, PgConnection, Postgres, Type,
    encode::IsNull,
    error::BoxDynError,
    postgres::{PgArgumentBuffer, PgTypeInfo},
};
use supply_chain_httpapi::models::BlastRadiusPlace;
use uuid::Uuid;

use super::{
    Error,
    question::{Asked, Exact},
};

/// One package version in one piece of software, with the key IDs of its findings that the question is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contains {
    pub artifact: Uuid,
    pub package: Package,
    pub vulnerabilities: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Package {
    pub package_type: String,
    pub name: String,
    pub version: String,
}

/// NOTE: `AFFECTS` alone would report too much: only the edge says that this software has the finding.
const OF_VULNERABILITY: &str = "MATCH (c:Cve {id: $key})-[:AFFECTS]->(p:Package)<-[r:CONTAINS]-(a:Artifact) \
     WHERE $key IN r.vulnerabilities RETURN [a.id, p.type, p.name, p.version, [$key]]";
/// The names in any case, and each Python name with the same letters: `Asked::names` decides.
const NAMES: &str = "MATCH (p:Package) WHERE p.name = $typed OR toLower(p.name) = $lower OR (p.type = 'python' \
     AND replace(replace(replace(toLower(p.name), '-', ''), '_', ''), '.', '') = $letters) \
     RETURN DISTINCT [p.name, p.type]";
const OF_PACKAGE: &str = "MATCH (p:Package)<-[r:CONTAINS]-(a:Artifact) \
     WHERE p.name = $name AND p.type = $type RETURN [a.id, p.type, p.name, p.version, r.vulnerabilities]";
const OF_SOFTWARE: &str = "MATCH (a:Artifact {id: $id})-[r:CONTAINS]->(p:Package) \
     WHERE size(r.vulnerabilities) > 0 RETURN [a.id, p.type, p.name, p.version, r.vulnerabilities]";
const RUNS: &str = "MATCH (a:Artifact)-[r:RUNS_IN]->(w:Workload)-[:RUNS_IN]->(c:Cluster) \
     RETURN [a.id, c.id, c.name, w.namespace, w.kind, w.name, r.copies]";

/// The parameters of a Cypher query. AGE takes them only as one typed parameter of a prepared statement.
struct Agtype(String);

impl Type<Postgres> for Agtype {
    fn type_info() -> PgTypeInfo {
        PgTypeInfo::with_name("ag_catalog.agtype")
    }
}

impl Encode<'_, Postgres> for Agtype {
    fn encode_by_ref(&self, buffer: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        // The binary form of an agtype: its version, then the JSON text.
        buffer.push(1);
        buffer.extend_from_slice(self.0.as_bytes());
        Ok(IsNull::No)
    }
}

/// Runs the Cypher `text`, which returns one list; `parameters` never become part of the text.
async fn cypher<T: DeserializeOwned>(
    sql: &mut PgConnection,
    text: &'static str,
    parameters: &Value,
) -> Result<Vec<T>, Error> {
    // AGE needs its schema on the path, and the other statements must not see it.
    sqlx::raw_sql("SET LOCAL search_path = ag_catalog, public")
        .execute(&mut *sql)
        .await?;
    let rows: Vec<String> = sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT agtype_to_json(answer)::text FROM cypher('supply_chain', $cypher$ {text} $cypher$, $1) \
         AS (answer agtype)"
    )))
    .bind(Agtype(parameters.to_string()))
    .persistent(false)
    .fetch_all(&mut *sql)
    .await?;
    sqlx::raw_sql("SET LOCAL search_path = public")
        .execute(sql)
        .await?;
    let read = |row: &String| serde_json::from_str(row).map_err(Error::Path);
    rows.iter().map(read).collect()
}

async fn contains(
    sql: &mut PgConnection,
    text: &'static str,
    parameters: &Value,
) -> Result<Vec<Contains>, Error> {
    type Row = (Uuid, String, String, String, Vec<String>);
    let rows: Vec<Row> = cypher(sql, text, parameters).await?;
    let path = |(artifact, package_type, name, version, vulnerabilities)| Contains {
        artifact,
        package: Package {
            package_type,
            name,
            version,
        },
        vulnerabilities,
    };
    Ok(rows.into_iter().map(path).collect())
}

/// The software with a finding of one of the key IDs.
/// NOTE: one traversal for each key: with `c.id IN $keys` AGE reads every `CONTAINS` edge.
pub async fn of_vulnerabilities(
    sql: &mut PgConnection,
    keys: &[String],
) -> Result<Vec<Contains>, Error> {
    let mut found = Vec::new();
    for key in keys {
        found.extend(contains(&mut *sql, OF_VULNERABILITY, &json!({ "key": key })).await?);
    }
    Ok(found)
}

/// The software with the asked package, and the other versions of that package.
#[derive(Debug)]
pub struct OfPackage {
    pub paths: Vec<Contains>,
    other: BTreeSet<String>,
}

/// How many other versions a caveat names.
const NAMED: usize = 5;

impl OfPackage {
    /// Why no software has the package: its name, or only its version; so a wrong version is no silent zero.
    /// NOTE: `web/src/lib/exposure/answer.ts` reads these two sentences; change both together.
    pub fn caveat(&self) -> Option<String> {
        if !self.paths.is_empty() {
            return None;
        }
        if self.other.is_empty() {
            return Some("No software in scope has a package with this name.".to_owned());
        }
        let named: Vec<&str> = self.other.iter().take(NAMED).map(String::as_str).collect();
        let more = match self.other.len().saturating_sub(NAMED) {
            0 => String::new(),
            more => format!(" and {more} more"),
        };
        Some(format!(
            "Software in scope has this package only in other versions: {}{more}.",
            named.join(", ")
        ))
    }
}

/// The software with the asked package, with or without findings.
pub async fn of_package(sql: &mut PgConnection, asked: &Asked) -> Result<OfPackage, Error> {
    let lower = asked.name.to_lowercase();
    let letters = lower.replace(['-', '_', '.'], "");
    let names = json!({ "typed": asked.name, "lower": lower, "letters": letters });
    let names: Vec<(String, String)> = cypher(&mut *sql, NAMES, &names).await?;
    let mut found = Vec::new();
    for (name, package_type) in names {
        if asked.names(&name, &package_type) {
            let one = json!({ "name": name, "type": package_type });
            found.extend(contains(&mut *sql, OF_PACKAGE, &one).await?);
        }
    }
    let (paths, others): (Vec<Contains>, Vec<Contains>) =
        (found.into_iter()).partition(|path| asked.covers(&path.package.version));
    let other = others.into_iter().map(|path| path.package.version);
    Ok(OfPackage {
        paths,
        other: other.collect(),
    })
}

/// The software with exactly this package, with or without findings.
pub async fn of_exact(sql: &mut PgConnection, exact: &Exact) -> Result<OfPackage, Error> {
    let mut found = Vec::new();
    for (name, _) in exact.splits() {
        let one = json!({ "name": name, "type": exact.package_type });
        found.extend(contains(&mut *sql, OF_PACKAGE, &one).await?);
    }
    let (paths, others): (Vec<Contains>, Vec<Contains>) = (found.into_iter()).partition(|path| {
        let Package {
            package_type,
            name,
            version,
        } = &path.package;
        exact.is(name, version, package_type)
    });
    let other = others.into_iter().map(|path| path.package.version);
    Ok(OfPackage {
        paths,
        other: other.collect(),
    })
}

/// The packages with findings of each piece of software.
pub async fn of_software(sql: &mut PgConnection, ids: &[Uuid]) -> Result<Vec<Contains>, Error> {
    let mut found = Vec::new();
    for id in ids {
        found.extend(contains(&mut *sql, OF_SOFTWARE, &json!({ "id": id })).await?);
    }
    Ok(found)
}

/// Where every running image runs, each by cluster, namespace and workload.
pub async fn places(sql: &mut PgConnection) -> Result<HashMap<Uuid, Vec<BlastRadiusPlace>>, Error> {
    type Row = (Uuid, Uuid, String, String, String, String, i64);
    let rows: Vec<Row> = cypher(sql, RUNS, &json!({})).await?;
    let mut places: HashMap<Uuid, Vec<BlastRadiusPlace>> = HashMap::new();
    for (artifact, cluster_id, cluster, namespace, kind, name, copies) in rows {
        let place = BlastRadiusPlace::new(cluster_id, cluster, namespace, kind, name, copies);
        places.entry(artifact).or_default().push(place);
    }
    for of_one in places.values_mut() {
        of_one.sort_by(|a, b| {
            let key = |place: &BlastRadiusPlace| {
                let BlastRadiusPlace {
                    cluster,
                    namespace,
                    workload_kind,
                    workload_name,
                    ..
                } = place;
                [cluster, namespace, workload_name, workload_kind].map(Clone::clone)
            };
            key(a).cmp(&key(b)).then(a.cluster_id.cmp(&b.cluster_id))
        });
    }
    Ok(places)
}
