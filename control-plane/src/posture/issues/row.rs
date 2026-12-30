//! One issue as the list and the detail read it (ARCH38): its ID in SQL and the lookups of a page's rows.

use crate::{
    enrichment::records::IN_SCOPE,
    ranking::order::{SEVERITY_RANK, order_by},
    triage::{self, PLACE_VERSION},
};

/// What the enrichment sources say about a list of aliases, as `records` reads it.
#[derive(Debug, Default, sqlx::FromRow)]
pub struct Records {
    /// The listed alias that `kev_added` is for.
    pub kev_id: Option<String>,
    pub kev_added: Option<String>,
    pub kev_version: Option<String>,
    pub kev_retrieved_us: Option<i64>,
    pub epss_value: Option<f64>,
    /// The same value as the exact decimal of its entry: the highest, which the order compares.
    pub epss_text: Option<String>,
    pub epss_id: Option<String>,
    pub epss_version: Option<String>,
    pub epss_retrieved_us: Option<i64>,
    pub cna_id: Option<String>,
    pub cna_assigner: Option<String>,
    pub cna_description: Option<String>,
    /// The CNA's CVSS entries as stored JSON.
    pub cna_cvss: Option<String>,
    pub cna_version: Option<String>,
    pub cna_retrieved_us: Option<i64>,
    pub osv_id: Option<String>,
    pub osv_summary: Option<String>,
    pub osv_details: Option<String>,
    /// The OSV `severity[]` as stored JSON.
    pub osv_severity: Option<String>,
    pub osv_version: Option<String>,
    pub osv_retrieved_us: Option<i64>,
}

/// One issue as `select` reads it.
#[derive(Debug, sqlx::FromRow)]
pub struct Row {
    pub id: String,
    pub vulnerability_id: String,
    pub package_type: String,
    pub package_name: String,
    pub package_version: String,
    pub rank: i32,
    /// The severity as `SEVERITY_RANK` numbers it; None for a licence.
    pub severity_rank: Option<i32>,
    pub kev: bool,
    pub within_rank: i32,
    /// `epss_rank` as text: the exact decimal the order compares.
    pub epss_key: String,
    pub places: i64,
    /// The finding-wide status.
    pub triage_status: String,
    /// The places whose own decision has another status, and those with their own decision.
    pub mixed: i64,
    pub own_decisions: i64,
    /// The status at the software that the list is about; None: the list is not of one.
    pub artifact_status: Option<String>,
    /// The decision that gives `triage_status`.
    #[sqlx(flatten)]
    pub decision: triage::Applied,
    pub needs_attention: bool,
    pub purl: Option<String>,
    pub description: Option<String>,
    pub fix_state: String,
    pub fix_versions: Vec<String>,
    pub retrieved_us: Option<i64>,
    /// What found the representative place, whose severity the issue has: `grype_db` or `osv`.
    pub severity_by: String,
    /// The record of that severity; None: not rated.
    pub severity_source: Option<String>,
    pub db_version: Option<String>,
    /// The snapshot of that record when it is an OSV one.
    pub severity_osv_version: Option<String>,
    pub severity_osv_retrieved_us: Option<i64>,
    /// The representative place's CVSS entries as stored JSON; None: scanned before Story 4.3.
    pub cvss: Option<String>,
    pub place_name: String,
    pub place_version: Option<String>,
    /// Every alias of every place, sorted.
    pub aliases: Vec<String>,
    /// What found the places (`grype_db`, `osv`), sorted.
    pub sources: Vec<String>,
    #[sqlx(flatten)]
    pub records: Records,
}

impl Row {
    /// What a vendor's claim can be about.
    pub fn about(&self) -> triage::About {
        triage::About {
            vulnerability_id: self.vulnerability_id.clone(),
            package: triage::Package {
                package_type: self.package_type.clone(),
                package_name: self.package_name.clone(),
                package_version: self.package_version.clone(),
            },
            aliases: self.aliases.clone(),
        }
    }
}

/// The ID of the issue `alias`: 128 bits of the SHA-256 of its key as a JSON array. Stable while the
/// key ID and package version stay the same; a hash, so it fits a URL.
pub fn id(alias: &str) -> String {
    format!(
        "left(encode(sha256(convert_to(array_to_json(ARRAY[{alias}.vulnerability_id, \
         {alias}.package_type, {alias}.package_name, {alias}.package_version])::text, 'UTF8')), \
         'hex'), 32)"
    )
}

/// The places in scope of the page's issue `g`, for the lookups below.
const PLACES_OF: &str = "f.vulnerability_id = g.vulnerability_id AND f.package_type = g.package_type \
     AND f.package_name = g.package_name AND f.package_version = g.package_version \
     AND a.removed_at IS NULL AND a.connection_id IS NOT NULL";

/// The CTE `snapshot_ids`: the current KEV and EPSS snapshots.
pub const SNAPSHOT_IDS: &str = "snapshot_ids AS (SELECT max(id) FILTER (WHERE source = 'kev') AS kev, \
     max(id) FILTER (WHERE source = 'epss') AS epss FROM enrichment.snapshots)";

/// When the snapshot `s` was retrieved.
const RETRIEVED: &str = "floor(extract(epoch FROM s.retrieved_at) * 1000000)::bigint";

/// The columns that `records` joins.
pub const RECORDS: &str = "kv.*, ep.*, cv.*, ov.*";

/// Joins the columns of `Records` for the list `aliases`; the CVE List record of `key` comes first.
/// NOTE: the statement has the CTE `snapshot_ids`.
pub fn records(aliases: &str, key: &str) -> String {
    let retrieved = RETRIEVED;
    format!(
        "LEFT JOIN LATERAL (SELECT k.cve_id AS kev_id, to_char(k.date_added, 'YYYY-MM-DD') AS kev_added, \
         s.version AS kev_version, {retrieved} AS kev_retrieved_us \
         FROM enrichment.kev k JOIN enrichment.snapshots s ON s.id = k.snapshot_id \
         WHERE k.snapshot_id = (SELECT kev FROM snapshot_ids) AND k.cve_id = ANY ({aliases}) \
         ORDER BY k.date_added, k.cve_id LIMIT 1) kv ON true \
         LEFT JOIN LATERAL (SELECT e.value::float8 AS epss_value, e.value::text AS epss_text, \
         e.cve_id AS epss_id, \
         s.version AS epss_version, {retrieved} AS epss_retrieved_us \
         FROM enrichment.epss e JOIN enrichment.snapshots s ON s.id = e.snapshot_id \
         WHERE e.snapshot_id = (SELECT epss FROM snapshot_ids) AND e.cve_id = ANY ({aliases}) \
         ORDER BY e.value DESC, e.cve_id LIMIT 1) ep ON true \
         LEFT JOIN LATERAL (SELECT c.cve_id AS cna_id, c.assigner AS cna_assigner, \
         c.description AS cna_description, c.cvss::text AS cna_cvss, s.version AS cna_version, \
         {retrieved} AS cna_retrieved_us \
         FROM enrichment.cve_records c JOIN enrichment.snapshots s ON s.id = c.snapshot_id \
         WHERE c.cve_id = ANY ({aliases}) AND c.state = 'PUBLISHED' \
         ORDER BY c.cve_id <> {key}, c.cve_id LIMIT 1) cv ON true \
         LEFT JOIN LATERAL (SELECT o.id AS osv_id, o.summary AS osv_summary, o.details AS osv_details, \
         o.severity::text AS osv_severity, s.version AS osv_version, {retrieved} AS osv_retrieved_us \
         FROM enrichment.osv_records o JOIN enrichment.snapshots s ON s.id = o.snapshot_id \
         WHERE o.keys && {aliases} AND o.withdrawn IS NULL \
         ORDER BY o.id <> ALL ({aliases}), o.id LIKE 'CVE-%', o.id LIMIT 1) ov ON true"
    )
}

/// The columns of the representative place: the finding `f`, its evaluation `ev` and that Grype DB `d`.
const LEAD: &str = "split_part(split_part(f.purl, '?', 1), '#', 1) AS purl, \
     f.description, f.fix_state, f.fix_versions, f.cvss::text AS cvss, \
     f.source AS severity_by, f.severity_source, ev.db_version, \
     floor(extract(epoch FROM d.activated_at) * 1000000)::bigint AS retrieved_us";

/// Reads the ranked issues of the relation `page` in order. `places` joins to an issue `g` its
/// representative place `r`, its first place `p` and the aliases and sources of all of them, `x`.
fn outline(places: &str) -> String {
    let retrieved = RETRIEVED;
    let (id, order) = (id("g"), order_by("g"));
    let decision = triage::current("g", "x.aliases");
    format!(
        "SELECT g.*, {id} AS id, g.epss_rank::text AS epss_key, \
         r.*, sv.*, p.*, x.*, dc.*, {RECORDS} FROM page g {places} \
         LEFT JOIN LATERAL (SELECT s.version AS severity_osv_version, \
         {retrieved} AS severity_osv_retrieved_us \
         FROM enrichment.osv_records o JOIN enrichment.snapshots s ON s.id = o.snapshot_id \
         WHERE r.severity_by = 'osv' AND o.id = r.severity_source) sv ON true \
         LEFT JOIN LATERAL ({decision}) dc ON true \
         {records} ORDER BY {order}",
        records = records("x.aliases", "g.vulnerability_id")
    )
}

/// Reads the ranked issues of the relation `page` in order, each with its representative place, its
/// first place and the facts that join on any alias. `artifact` is a placeholder or `NULL`.
pub fn select(artifact: &str) -> String {
    outline(&format!(
        "CROSS JOIN LATERAL (SELECT {LEAD} \
         FROM scan.findings f JOIN inventory.artifacts a ON a.id = f.artifact_id \
         JOIN scan.evaluations ev ON ev.artifact_id = f.artifact_id \
         LEFT JOIN feeds.grype_databases d ON d.version = ev.db_version WHERE {PLACES_OF} \
         ORDER BY {SEVERITY_RANK}, (f.cvss IS NULL), ev.evaluated_at DESC, \
         f.artifact_id, f.package_id LIMIT 1) r \
         CROSS JOIN LATERAL (SELECT a.repository AS place_name, \
         {PLACE_VERSION} AS place_version \
         FROM scan.findings f JOIN inventory.artifacts a ON a.id = f.artifact_id \
         WHERE {PLACES_OF} ORDER BY 1, 2 NULLS LAST, a.id LIMIT 1) p \
         CROSS JOIN LATERAL (SELECT array_agg(DISTINCT alias ORDER BY alias) AS aliases, \
         coalesce(array_agg(DISTINCT f.source ORDER BY f.source) \
         FILTER (WHERE {artifact}::uuid IS NULL OR f.artifact_id = {artifact}::uuid), '{{}}') AS sources \
         FROM scan.findings f JOIN inventory.artifacts a ON a.id = f.artifact_id \
         CROSS JOIN LATERAL unnest(f.aliases) AS alias WHERE {PLACES_OF}) x"
    ))
}

/// The same rows as `select` for a `page` of at most some hundred numbered issues, with one read of their places.
/// NOTE: the package is one array: with three columns Postgres expects one row and picks a very slow plan.
pub fn select_many() -> String {
    let outline = outline(&format!(
        "CROSS JOIN LATERAL (SELECT {LEAD} FROM lead_place ev \
         JOIN scan.findings f ON f.artifact_id = ev.artifact_id AND f.package_id = ev.package_id \
         AND f.vulnerability_id = g.vulnerability_id \
         LEFT JOIN feeds.grype_databases d ON d.version = ev.db_version WHERE ev.n = g.n) r \
         CROSS JOIN LATERAL (SELECT place_name, place_version FROM first_place WHERE n = g.n) p \
         CROSS JOIN LATERAL (SELECT aliases, sources FROM together WHERE n = g.n) x"
    ));
    format!(
        "software AS MATERIALIZED (SELECT a.id, a.repository AS place_name, \
         {PLACE_VERSION} AS place_version, ev.db_version, ev.evaluated_at FROM inventory.artifacts a \
         LEFT JOIN scan.evaluations ev ON ev.artifact_id = a.id WHERE {IN_SCOPE}), \
         found AS MATERIALIZED (SELECT g.n, f.artifact_id, f.package_id, {SEVERITY_RANK} AS severity, \
         f.cvss IS NULL AS no_cvss, f.aliases, f.source, s.place_name, s.place_version, s.db_version, \
         s.evaluated_at FROM scan.findings f JOIN page g ON g.vulnerability_id = f.vulnerability_id \
         AND ARRAY[g.package_type, g.package_name, g.package_version] \
         = ARRAY[f.package_type, f.package_name, f.package_version] \
         JOIN software s ON s.id = f.artifact_id), \
         lead_place AS MATERIALIZED (SELECT DISTINCT ON (n) n, artifact_id, package_id, db_version \
         FROM found WHERE evaluated_at IS NOT NULL \
         ORDER BY n, severity, no_cvss, evaluated_at DESC, artifact_id, package_id), \
         first_place AS MATERIALIZED (SELECT DISTINCT ON (n) n, place_name, place_version \
         FROM found ORDER BY n, place_name, place_version NULLS LAST, artifact_id), \
         together AS MATERIALIZED (SELECT f.n, array_agg(DISTINCT alias ORDER BY alias) AS aliases, \
         array_agg(DISTINCT f.source ORDER BY f.source) AS sources \
         FROM (SELECT DISTINCT n, aliases, source FROM found) f \
         CROSS JOIN LATERAL unnest(f.aliases) AS alias GROUP BY f.n) {outline}"
    )
}
