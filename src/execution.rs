//! Execute allowed SQL statements against MySQL via sqlx.
//!
//! SELECT: fetch rows and return as JSON-serializable list of column-name → value.
//! DML/DDL: execute and return rows affected. Only called when policy already allowed the statement.

use crate::analysis::{AnalysisResult, StatementKind};
use serde::Serialize;
use sqlx::mysql::MySqlRow;
use sqlx::Column;
use sqlx::Row;
use sqlx::MySqlPool;
use std::collections::HashMap;

/// Result of executing a statement: either rows (SELECT) or rows affected (DML/DDL).
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum ExecutionResult {
    Rows {
        columns: Vec<String>,
        rows: Vec<HashMap<String, serde_json::Value>>,
    },
    RowsAffected { rows_affected: u64 },
}

/// Error from execution (DB error or unsupported statement type for execution).
#[derive(Debug, Clone)]
pub struct ExecutionError(pub String);

impl std::fmt::Display for ExecutionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ExecutionError {}

impl From<sqlx::Error> for ExecutionError {
    fn from(e: sqlx::Error) -> Self {
        ExecutionError(e.to_string())
    }
}

/// Execute the SQL statement. Uses analysis to decide: SELECT → fetch_all, DML/DDL → execute.
pub async fn execute(
    pool: &MySqlPool,
    sql: &str,
    analysis: &AnalysisResult,
) -> Result<ExecutionResult, ExecutionError> {
    let sql = sql.trim();
    match analysis.kind {
        StatementKind::Select => execute_select(pool, sql).await,
        StatementKind::Dml(_) | StatementKind::Ddl => execute_dml_or_ddl(pool, sql).await,
    }
}

async fn execute_select(
    pool: &MySqlPool,
    sql: &str,
) -> Result<ExecutionResult, ExecutionError> {
    let rows = sqlx::raw_sql(sql).fetch_all(pool).await?;
    let mut out_rows = Vec::with_capacity(rows.len());
    let columns: Vec<String> = if let Some(first) = rows.first() {
        first.columns().iter().map(|c| c.name().to_string()).collect()
    } else {
        return Ok(ExecutionResult::Rows {
            columns: vec![],
            rows: vec![],
        });
    };

    for row in &rows {
        let mut map = HashMap::<String, serde_json::Value>::new();
        for (i, col) in columns.iter().enumerate() {
            let value = row_to_value(row, i);
            map.insert(col.clone(), value);
        }
        out_rows.push(map);
    }

    Ok(ExecutionResult::Rows {
        columns,
        rows: out_rows,
    })
}

fn row_to_value(row: &MySqlRow, index: usize) -> serde_json::Value {
    // Try common types; fall back to string or null.
    if let Ok(v) = row.try_get::<Option<String>, _>(index) {
        return v
            .map(serde_json::Value::String)
            .unwrap_or(serde_json::Value::Null);
    }
    if let Ok(v) = row.try_get::<Option<i64>, _>(index) {
        return v
            .map(|n| serde_json::Value::Number(serde_json::Number::from(n)))
            .unwrap_or(serde_json::Value::Null);
    }
    if let Ok(v) = row.try_get::<Option<f64>, _>(index) {
        return v
            .and_then(|f| serde_json::Number::from_f64(f).map(serde_json::Value::Number))
            .unwrap_or(serde_json::Value::Null);
    }
    if let Ok(v) = row.try_get::<Option<bool>, _>(index) {
        return v
            .map(serde_json::Value::Bool)
            .unwrap_or(serde_json::Value::Null);
    }
    serde_json::Value::Null
}

async fn execute_dml_or_ddl(pool: &MySqlPool, sql: &str) -> Result<ExecutionResult, ExecutionError> {
    let result = sqlx::raw_sql(sql).execute(pool).await?;
    let rows_affected = result.rows_affected();
    Ok(ExecutionResult::RowsAffected { rows_affected })
}
