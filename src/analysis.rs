//! SQL analysis: parse incoming SQL and extract statement type, tables, and columns.
//!
//! Uses the `sqlparser` crate to build an AST and then walks it to produce a
//! normalized analysis result. This is "best effort"—complex SQL (CTEs,
//! deep subqueries, some dialects) may not be fully reflected.

use sqlparser::ast::{
    Assignment, Expr, ObjectName, SelectItem, SetExpr, Statement, TableFactor, TableWithJoins,
};
use sqlparser::dialect::GenericDialect;
use sqlparser::parser::ParserError;
use std::fmt;

// -----------------------------------------------------------------------------
// Public types: what the rest of the proxy consumes
// -----------------------------------------------------------------------------

/// High-level kind of the SQL statement (DDL, DML, or SELECT).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatementKind {
    /// CREATE, ALTER, DROP, etc.
    Ddl,
    /// INSERT, UPDATE, or DELETE.
    Dml(DmlKind),
    /// SELECT (read-only query).
    Select,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmlKind {
    Insert,
    Update,
    Delete,
}

/// Normalized table reference: optional database/schema + table name.
/// We store the last component as "table" and everything before as schema/database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableRef {
    /// Database or schema name, if present (e.g. from `db.table`).
    pub database_or_schema: Option<String>,
    /// Table name (last component of ObjectName).
    pub table: String,
}

impl TableRef {
    fn from_object_name(name: &ObjectName) -> Self {
        let parts: Vec<String> = name.0.iter().map(|i| i.value.clone()).collect();
        if parts.is_empty() {
            return TableRef {
                database_or_schema: None,
                table: String::new(),
            };
        }
        if parts.len() == 1 {
            TableRef {
                database_or_schema: None,
                table: parts[0].clone(),
            }
        } else {
            let table = parts.last().cloned().unwrap_or_default();
            let database_or_schema = Some(parts[..parts.len() - 1].join("."));
            TableRef {
                database_or_schema,
                table,
            }
        }
    }
}

/// Result of analyzing a single SQL statement.
#[derive(Debug, Clone)]
pub struct AnalysisResult {
    /// Whether this is DDL, DML, or SELECT.
    pub kind: StatementKind,
    /// Tables referenced (from FROM, JOIN, INSERT INTO, UPDATE, DELETE FROM, etc.).
    pub tables: Vec<TableRef>,
    /// For SELECT: column/expression names we can derive from the projection (best effort).
    /// For DML: affected column names where easily available (e.g. INSERT column list, UPDATE SET columns).
    pub columns: Vec<String>,
}

impl fmt::Display for AnalysisResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "kind={:?}, tables=[", self.kind)?;
        for (i, t) in self.tables.iter().enumerate() {
            if i > 0 {
                write!(f, ", ")?;
            }
            if let Some(ref db) = t.database_or_schema {
                write!(f, "{}.{}", db, t.table)?;
            } else {
                write!(f, "{}", t.table)?;
            }
        }
        write!(f, "], columns=[{}]", self.columns.join(", "))
    }
}

/// Error returned when analysis fails (e.g. parse error or unsupported statement).
#[derive(Debug, Clone)]
pub struct AnalysisError {
    pub message: String,
}

impl fmt::Display for AnalysisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for AnalysisError {}

impl From<ParserError> for AnalysisError {
    fn from(e: ParserError) -> Self {
        AnalysisError {
            message: e.to_string(),
        }
    }
}

// -----------------------------------------------------------------------------
// Parser and AST walking
// -----------------------------------------------------------------------------

/// Analyzes a single SQL statement string.
/// Returns an error if the SQL does not parse or we do not support the statement type.
pub fn analyze(sql: &str) -> Result<AnalysisResult, AnalysisError> {
    let dialect = GenericDialect::default();
    let mut statements = sqlparser::parser::Parser::parse_sql(&dialect, sql)?;

    if statements.len() > 1 {
        return Err(AnalysisError {
            message: "Multiple statements not supported; send one statement per request".to_string(),
        });
    }

    let stmt = statements
        .pop()
        .ok_or_else(|| AnalysisError {
            message: "No statement found (empty or comment-only input)".to_string(),
        })?;

    analyze_statement(&stmt)
}

fn analyze_statement(stmt: &Statement) -> Result<AnalysisResult, AnalysisError> {
    match stmt {
        Statement::Query(query) => analyze_query(query),
        Statement::Insert {
            table_name,
            columns,
            ..
        } => {
            let tables = vec![TableRef::from_object_name(table_name)];
            let columns = columns.iter().map(|c| c.value.clone()).collect();
            Ok(AnalysisResult {
                kind: StatementKind::Dml(DmlKind::Insert),
                tables,
                columns,
            })
        }
        Statement::Update { table, assignments, .. } => {
            let tables = tables_from_table_with_joins(table);
            let columns = assignments
                .iter()
                .filter_map(|a| assignment_column(a))
                .collect();
            Ok(AnalysisResult {
                kind: StatementKind::Dml(DmlKind::Update),
                tables,
                columns,
            })
        }
        Statement::Delete { from, tables: delete_tables, .. } => {
            let table_refs = if !delete_tables.is_empty() {
                delete_tables.iter().map(TableRef::from_object_name).collect()
            } else {
                tables_from_from_table(from)
            };
            Ok(AnalysisResult {
                kind: StatementKind::Dml(DmlKind::Delete),
                tables: table_refs,
                columns: vec![], // DELETE has no column list in AST
            })
        }
        Statement::CreateTable { name, .. } | Statement::CreateView { name, .. } => {
            ddl_result(name)
        }
        Statement::CreateIndex { table_name, .. } => ddl_result(table_name),
        Statement::CreateDatabase { db_name, .. } => ddl_result(db_name),
        Statement::CreateSchema { .. } => Ok(AnalysisResult {
            kind: StatementKind::Ddl,
            tables: vec![], // schema name has different type; treat as DDL with no table ref
            columns: vec![],
        }),
        Statement::AlterTable { name, .. } | Statement::AlterView { name, .. } => {
            ddl_result(name)
        }
        Statement::Drop { names, .. } => {
            let tables = names.iter().map(TableRef::from_object_name).collect();
            Ok(AnalysisResult {
                kind: StatementKind::Ddl,
                tables,
                columns: vec![],
            })
        }
        _ => Err(AnalysisError {
            message: format!(
                "Unsupported statement type for analysis: {}",
                format_statement_variant(stmt)
            ),
        }),
    }
}

fn ddl_result(name: &ObjectName) -> Result<AnalysisResult, AnalysisError> {
    let tables = vec![TableRef::from_object_name(name)];
    Ok(AnalysisResult {
        kind: StatementKind::Ddl,
        tables,
        columns: vec![],
    })
}

fn format_statement_variant(s: &Statement) -> String {
    // Debug format and strip common prefix for a short name
    let d = format!("{:?}", s);
    d.split(' ').next().unwrap_or(&d).to_string()
}

fn analyze_query(query: &sqlparser::ast::Query) -> Result<AnalysisResult, AnalysisError> {
    let (tables, columns) = analyze_set_expr(query.body.as_ref())?;
    Ok(AnalysisResult {
        kind: StatementKind::Select,
        tables,
        columns,
    })
}

fn analyze_set_expr(expr: &SetExpr) -> Result<(Vec<TableRef>, Vec<String>), AnalysisError> {
    match expr {
        SetExpr::Select(select) => {
            let tables = select
                .from
                .iter()
                .flat_map(tables_from_table_with_joins)
                .collect();
            let columns = select
                .projection
                .iter()
                .flat_map(select_item_to_columns)
                .collect();
            Ok((tables, columns))
        }
        SetExpr::Query(sub) => {
            let r = analyze_query(sub)?;
            Ok((r.tables, r.columns))
        }
        SetExpr::SetOperation { left, .. } => {
            // Use left side for tables/columns; union could add more
            analyze_set_expr(left)
        }
        SetExpr::Values(_) | SetExpr::Insert(_) | SetExpr::Update(_) | SetExpr::Table(_) => {
            Ok((vec![], vec![]))
        }
    }
}

fn tables_from_table_with_joins(t: &TableWithJoins) -> Vec<TableRef> {
    table_factor_to_refs(&t.relation)
}

fn table_factor_to_refs(factor: &TableFactor) -> Vec<TableRef> {
    match factor {
        TableFactor::Table { name, .. } => vec![TableRef::from_object_name(name)],
        TableFactor::Derived { .. } | TableFactor::NestedJoin { .. } => vec![],
        _ => vec![],
    }
}

fn tables_from_from_table(from: &sqlparser::ast::FromTable) -> Vec<TableRef> {
    let joins = match from {
        sqlparser::ast::FromTable::WithFromKeyword(v) => v,
        sqlparser::ast::FromTable::WithoutKeyword(v) => v,
    };
    joins
        .iter()
        .flat_map(tables_from_table_with_joins)
        .collect()
}

fn select_item_to_columns(item: &SelectItem) -> Vec<String> {
    match item {
        SelectItem::UnnamedExpr(expr) => expr_to_column_name(expr).into_iter().collect(),
        SelectItem::ExprWithAlias { alias, .. } => vec![alias.value.clone()],
        SelectItem::QualifiedWildcard(name, _) => {
            vec![name.0.last().map(|i| i.value.clone()).unwrap_or_default()]
        }
        SelectItem::Wildcard(_) => vec![], // SELECT *: we don't know column names from AST
    }
}

fn expr_to_column_name(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Identifier(ident) => Some(ident.value.clone()),
        Expr::CompoundIdentifier(parts) => parts.last().map(|i| i.value.clone()),
        _ => None,
    }
}

fn assignment_column(a: &Assignment) -> Option<String> {
    // In sqlparser 0.45, Assignment.id is Vec<Ident>; the last component is the column name.
    a.id.last().map(|i| i.value.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_simple() {
        let r = analyze("SELECT id, name FROM customers").unwrap();
        assert!(matches!(r.kind, StatementKind::Select));
        assert_eq!(r.tables.len(), 1);
        assert_eq!(r.tables[0].table, "customers");
        assert!(r.columns.iter().any(|c| c == "id"));
        assert!(r.columns.iter().any(|c| c == "name"));
    }

    #[test]
    fn insert_columns() {
        let r = analyze("INSERT INTO orders (customer_id, amount) VALUES (1, 99)").unwrap();
        assert!(matches!(r.kind, StatementKind::Dml(DmlKind::Insert)));
        assert_eq!(r.tables[0].table, "orders");
        assert!(r.columns.contains(&"customer_id".to_string()));
        assert!(r.columns.contains(&"amount".to_string()));
    }

    #[test]
    fn update_table_and_columns() {
        let r = analyze("UPDATE customers SET name = 'x', email = 'y' WHERE id = 1").unwrap();
        assert!(matches!(r.kind, StatementKind::Dml(DmlKind::Update)));
        assert_eq!(r.tables[0].table, "customers");
        assert!(r.columns.contains(&"name".to_string()));
        assert!(r.columns.contains(&"email".to_string()));
    }

    #[test]
    fn delete_table() {
        let r = analyze("DELETE FROM orders WHERE id = 1").unwrap();
        assert!(matches!(r.kind, StatementKind::Dml(DmlKind::Delete)));
        assert_eq!(r.tables[0].table, "orders");
    }

    #[test]
    fn ddl_create_table() {
        let r = analyze("CREATE TABLE t (id INT)").unwrap();
        assert!(matches!(r.kind, StatementKind::Ddl));
        assert_eq!(r.tables[0].table, "t");
    }
}
