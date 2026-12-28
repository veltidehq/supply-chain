//! The JSON form: the record of the export, the provenance as the API gives it, the rows in the shapes of the API
//! and, for `exposure`, the answer without the parts that stand beside it.

use serde::Serialize;
use serde_json::{Value, json};

use super::{
    Error,
    store::Record,
    view::{Rows, View},
};

pub fn file(view: &View, record: &Record) -> Result<Vec<u8>, Error> {
    #[derive(Serialize)]
    struct File<'a> {
        export: &'a Record,
        provenance: &'a supply_chain_httpapi::models::Provenance,
        #[serde(skip_serializing_if = "Option::is_none")]
        checked_at: Option<jiff::Timestamp>,
        #[serde(skip_serializing_if = "Option::is_none")]
        answer: Option<Value>,
        rows: Value,
    }
    let (rows, list) = match &view.rows {
        Rows::Affected { items, .. } => (json!(items), "software"),
        Rows::Inside(items) => (json!(items), "findings"),
        Rows::Findings(items) => (json!(items), ""),
        Rows::Software { items, .. } => (json!(items), ""),
    };
    let mut answer = view.answer.as_ref().map(|answer| json!(answer));
    if let Some(Value::Object(fields)) = &mut answer {
        // `rows` and `provenance` hold these.
        fields.remove(list);
        fields.remove("provenance");
    }
    let mut bytes = serde_json::to_vec_pretty(&File {
        export: record,
        provenance: &view.provenance,
        checked_at: view.checked_at,
        answer,
        rows,
    })?;
    bytes.push(b'\n');
    Ok(bytes)
}
