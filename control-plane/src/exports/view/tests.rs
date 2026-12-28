//! Which options an export takes.

use serde_json::json;

use super::*;

#[test]
fn a_view_takes_only_its_own_options() {
    let id = "01990000-0000-7000-8000-000000000001";
    for good in [
        json!({ "view": "software" }),
        json!({ "view": "findings", "format": "json", "filters": { "status": "untriaged", "q": " " } }),
        json!({ "view": "exposure", "query_id": id }),
        json!({ "view": "exposure", "query_id": id, "software_sort": "copies", "software_descending": true }),
        json!({ "view": "exposure", "query_id": id, "format": "pdf", "paper": "us_letter" }),
    ] {
        assert!(New::checked(good.clone()).is_ok(), "{good}");
    }
    for bad in [
        json!([]),
        json!({}),
        json!({ "view": "home" }),
        json!({ "view": "software", "format": "xml" }),
        json!({ "view": "software", "rows": [] }),
        json!({ "view": "software", "query_id": id }),
        json!({ "view": "software", "filters": {} }),
        json!({ "view": "software", "format": "pdf" }),
        json!({ "view": "findings", "format": "pdf" }),
        json!({ "view": "findings", "paper": "a4" }),
        json!({ "view": "findings", "software_sort": "name" }),
        json!({ "view": "findings", "filters": { "artifact_id": id } }),
        json!({ "view": "findings", "filters": { "q": "a\0" } }),
        json!({ "view": "findings", "filters": { "q": "a".repeat(201) } }),
        json!({ "view": "exposure" }),
        json!({ "view": "exposure", "query_id": "1" }),
        json!({ "view": "exposure", "query_id": id, "filters": {} }),
        json!({ "view": "exposure", "query_id": id, "paper": "a4" }),
        json!({ "view": "exposure", "query_id": id, "software_descending": true }),
    ] {
        assert!(New::checked(bad.clone()).is_err(), "{bad}");
    }
}
