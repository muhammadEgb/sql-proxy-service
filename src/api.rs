//! API request/response types and the query pipeline (analyze → policy → execution → audit).
//!
//! The handler receives `{ "user_id", "sql" }`, runs analysis, policy evaluation,
//! execution when allowed, and writes an audit record for every request.

use crate::analysis::{self, AnalysisResult};
use crate::audit;
use crate::classification::{self, ColumnClassification};
use crate::execution::{execute, ExecutionResult};
use crate::policy::{PolicyOutcome, PolicyStore};
use serde::{Deserialize, Serialize};
use sqlx::MySqlPool;
use std::path::Path;

// -----------------------------------------------------------------------------
// Request: what the client sends
// -----------------------------------------------------------------------------

/// Body for `POST /query`. Every statement is evaluated in the context of this user.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct QueryRequest {
    /// Identity of the user issuing the SQL (used for policy evaluation and audit).
    pub user_id: String,
    /// The SQL statement to analyze and optionally execute.
    pub sql: String,
}

// -----------------------------------------------------------------------------
// Response: what the server returns
// -----------------------------------------------------------------------------

/// JSON response for `POST /query`.
#[derive(Debug, Clone, Serialize)]
pub struct QueryResponse {
    /// Whether the statement was allowed by policy (and was executed).
    pub allowed: bool,
    /// Human-readable message (e.g. "Statement allowed" or summary).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// If denied or analysis failed: error or denial reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Brief analysis summary (statement type, tables, columns) when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub analysis: Option<String>,
    /// Execution result (rows for SELECT, rows_affected for DML/DDL) when allowed and executed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<ExecutionResult>,
    /// Sensitive data classifications for SELECT result columns (e.g. PII.Email, PII.Phone).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classifications: Option<Vec<ColumnClassification>>,
}

impl QueryResponse {
    pub fn allowed(
        analysis: &AnalysisResult,
        result: Option<ExecutionResult>,
        classifications: Option<Vec<ColumnClassification>>,
    ) -> Self {
        Self {
            allowed: true,
            message: Some("Statement allowed".to_string()),
            error: None,
            analysis: Some(analysis.to_string()),
            result,
            classifications,
        }
    }

    pub fn denied(reason: String, analysis: Option<&AnalysisResult>) -> Self {
        Self {
            allowed: false,
            message: None,
            error: Some(reason),
            analysis: analysis.map(|a| a.to_string()),
            result: None,
            classifications: None,
        }
    }

    pub fn analysis_error(err: String) -> Self {
        Self {
            allowed: false,
            message: None,
            error: Some(err),
            analysis: None,
            result: None,
            classifications: None,
        }
    }

    pub fn execution_error(err: String, analysis: Option<&AnalysisResult>) -> Self {
        Self {
            allowed: false,
            message: None,
            error: Some(err),
            analysis: analysis.map(|a| a.to_string()),
            result: None,
            classifications: None,
        }
    }
}

// -----------------------------------------------------------------------------
// Pipeline: analyze → policy (no execution yet)
// -----------------------------------------------------------------------------

/// Result of the query pipeline: response body and the HTTP status to use.
pub struct QueryResult {
    pub status: axum::http::StatusCode,
    pub response: QueryResponse,
}

/// Build statement_type and tables_referenced from analysis for audit.
fn audit_fields_from_analysis(analysis: &AnalysisResult) -> (String, Vec<String>) {
    let statement_type = format!("{:?}", analysis.kind);
    let tables: Vec<String> = analysis
        .tables
        .iter()
        .map(|t| {
            t.database_or_schema
                .as_ref()
                .map(|d| format!("{}.{}", d, t.table))
                .unwrap_or_else(|| t.table.clone())
        })
        .collect();
    (statement_type, tables)
}

/// Runs the pipeline: analyze → policy → execute (when allowed) → audit.
/// Writes one audit record for every request. Returns response and status.
pub async fn handle_query(
    request: QueryRequest,
    policy_store: &PolicyStore,
    pool: Option<&MySqlPool>,
    audit_path: Option<&Path>,
) -> QueryResult {
    use axum::http::StatusCode;

    let user_id = request.user_id.clone();
    let sql = request.sql.trim().to_string();

    if request.sql.trim().is_empty() {
        let response = QueryResponse::analysis_error("SQL statement is empty".to_string());
        let record = audit::make_audit_record(
            user_id,
            sql,
            None,
            None,
            false,
            Some("SQL statement is empty".to_string()),
            None,
            None,
        );
        let _ = audit::write_audit(&record, audit_path);
        return QueryResult {
            status: StatusCode::BAD_REQUEST,
            response,
        };
    }

    let analysis = match analysis::analyze(request.sql.trim()) {
        Ok(a) => a,
        Err(e) => {
            let err_str = e.to_string();
            let response = QueryResponse::analysis_error(err_str.clone());
            let record = audit::make_audit_record(
                user_id,
                sql,
                None,
                None,
                false,
                Some(err_str),
                None,
                None,
            );
            let _ = audit::write_audit(&record, audit_path);
            return QueryResult {
                status: StatusCode::BAD_REQUEST,
                response,
            };
        }
    };

    let (statement_type, tables_referenced) = audit_fields_from_analysis(&analysis);

    match policy_store.evaluate(&analysis, &request.user_id) {
        PolicyOutcome::Deny(reason) => {
            let response = QueryResponse::denied(reason.clone(), Some(&analysis));
            let record = audit::make_audit_record(
                user_id,
                sql,
                Some(statement_type),
                Some(tables_referenced),
                false,
                Some(reason),
                None,
                None,
            );
            let _ = audit::write_audit(&record, audit_path);
            return QueryResult {
                status: StatusCode::FORBIDDEN,
                response,
            };
        }
        PolicyOutcome::Allow => {}
    }

    // Allowed: execute if we have a pool.
    let result = match pool {
        Some(p) => match execute(p, request.sql.trim(), &analysis).await {
            Ok(r) => Some(r),
            Err(e) => {
                let err_str = e.to_string();
                let response =
                    QueryResponse::execution_error(err_str.clone(), Some(&analysis));
                let record = audit::make_audit_record(
                    user_id,
                    sql,
                    Some(statement_type),
                    Some(tables_referenced),
                    true,
                    None,
                    None,
                    Some(err_str),
                );
                let _ = audit::write_audit(&record, audit_path);
                return QueryResult {
                    status: StatusCode::INTERNAL_SERVER_ERROR,
                    response,
                };
            }
        },
        None => None,
    };

    // Classify sensitive columns when we have SELECT rows.
    let classifications = match &result {
        Some(ExecutionResult::Rows { columns, rows }) => {
            let list = classification::classify_columns(columns, rows);
            if list.is_empty() {
                None
            } else {
                Some(list.clone())
            }
        }
        _ => None,
    };

    let record = audit::make_audit_record(
        user_id,
        sql,
        Some(statement_type),
        Some(tables_referenced),
        true,
        None,
        classifications.clone(),
        None,
    );
    let _ = audit::write_audit(&record, audit_path);

    QueryResult {
        status: StatusCode::OK,
        response: QueryResponse::allowed(&analysis, result, classifications),
    }
}
