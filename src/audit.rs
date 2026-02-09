//! Audit logging: one record per request (allowed or denied).
//!
//! Each record captures who did what, the decision, and any denial/error so we can
//! attribute actions to users, debug denials, and support compliance on sensitive data access.

use crate::classification::ColumnClassification;
use chrono::Utc;
use serde::Serialize;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

/// One audit log entry for a single query request.
#[derive(Debug, Clone, Serialize)]
pub struct AuditRecord {
    /// When the request was processed (UTC).
    pub timestamp: String,
    /// User who submitted the SQL.
    pub user_id: String,
    /// SQL as received (or normalized if we add that later).
    pub sql: String,
    /// Statement type from analysis: "Select", "Ddl", "Dml(Insert)", etc.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statement_type: Option<String>,
    /// Table names referenced (e.g. ["customers", "orders"]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tables_referenced: Option<Vec<String>>,
    /// "allowed" or "denied".
    pub decision: String,
    /// If denied: reason (e.g. "no policy matches table 'x'").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub denial_reason: Option<String>,
    /// If SELECT and allowed: PII classifications for result columns.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classifications: Option<Vec<ColumnClassification>>,
    /// If execution failed after allow: error message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_error: Option<String>,
}

/// Write a single audit record as a JSON line. Appends to `path` if it exists.
/// If `path` is None, writes to stdout.
pub fn write_audit(record: &AuditRecord, path: Option<&Path>) -> std::io::Result<()> {
    let line = serde_json::to_string(record).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let line = line + "\n";

    match path {
        Some(p) => {
            let mut f = OpenOptions::new().create(true).append(true).write(true).open(p)?;
            f.write_all(line.as_bytes())?;
        }
        None => {
            std::io::stdout().write_all(line.as_bytes())?;
        }
    }
    Ok(())
}

/// Build an audit record from pipeline inputs and response.
pub fn make_audit_record(
    user_id: String,
    sql: String,
    statement_type: Option<String>,
    tables_referenced: Option<Vec<String>>,
    allowed: bool,
    denial_reason: Option<String>,
    classifications: Option<Vec<ColumnClassification>>,
    execution_error: Option<String>,
) -> AuditRecord {
    AuditRecord {
        timestamp: Utc::now().to_rfc3339(),
        user_id,
        sql,
        statement_type,
        tables_referenced,
        decision: if allowed { "allowed" } else { "denied" }.to_string(),
        denial_reason,
        classifications,
        execution_error,
    }
}
