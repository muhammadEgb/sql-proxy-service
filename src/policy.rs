//! Access policies: allow or block access by database/schema/table (and optionally user).
//!
//! Rules are evaluated with **most specific match wins** and **BLOCK overrides ALLOW**.
//! If no rule matches a referenced table, access is **denied** (default deny).

use crate::analysis::{AnalysisResult, TableRef};

// -----------------------------------------------------------------------------
// Public types
// -----------------------------------------------------------------------------

/// Granularity of a policy rule (more specific = higher priority when matching).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PolicyLevel {
    /// Matches by database (e.g. "sql_proxy").
    Database = 1,
    /// Matches by schema; in MySQL often same as database (e.g. "sql_proxy").
    Schema = 2,
    /// Matches by table name, optionally qualified (e.g. "customers" or "sql_proxy.customers").
    Table = 3,
}

/// Allow or block access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Block,
}

/// A single policy rule: at a given level, a target name, and Allow/Block.
/// Optionally scoped to a user (None = applies to all users).
#[derive(Debug, Clone)]
pub struct PolicyRule {
    pub level: PolicyLevel,
    /// What to match: database name, schema name, or table name (optionally "schema.table").
    pub target: String,
    pub decision: PolicyDecision,
    /// If set, this rule applies only to this user; otherwise it applies to all users.
    pub user_id: Option<String>,
}

/// Result of policy evaluation: allow execution or deny with a reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyOutcome {
    Allow,
    Deny(String),
}

/// Policy store: holds rules and evaluates access for a given analysis and user.
#[derive(Debug, Clone, Default)]
pub struct PolicyStore {
    rules: Vec<PolicyRule>,
}

impl PolicyStore {
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Add a rule (order does not matter; resolution is by specificity and BLOCK overrides ALLOW).
    pub fn add(&mut self, rule: PolicyRule) {
        self.rules.push(rule);
    }

    /// Add multiple rules.
    pub fn add_rules(&mut self, rules: impl IntoIterator<Item = PolicyRule>) {
        self.rules.extend(rules);
    }

    /// Evaluate access for this statement. Every referenced table must be allowed;
    /// if any table is denied, the whole statement is denied.
    pub fn evaluate(&self, analysis: &AnalysisResult, user_id: &str) -> PolicyOutcome {
        if analysis.tables.is_empty() {
            // No table references (e.g. some DDL or unsupported); allow by default for simplicity.
            return PolicyOutcome::Allow;
        }

        for table_ref in &analysis.tables {
            match self.evaluate_table(table_ref, user_id) {
                PolicyOutcome::Allow => {}
                PolicyOutcome::Deny(reason) => return PolicyOutcome::Deny(reason),
            }
        }

        PolicyOutcome::Allow
    }

    /// Evaluate access for a single table reference.
    fn evaluate_table(&self, table_ref: &TableRef, user_id: &str) -> PolicyOutcome {
        let db_or_schema = table_ref.database_or_schema.as_deref().unwrap_or("");
        let table = &table_ref.table;
        let qualified_table = if db_or_schema.is_empty() {
            table.clone()
        } else {
            format!("{}.{}", db_or_schema, table)
        };

        // Database name: first component of database_or_schema, or database_or_schema itself.
        let database_name = db_or_schema
            .split('.')
            .next()
            .unwrap_or(db_or_schema)
            .to_string();

        // Collect all rules that match this table ref (global or for this user).
        let mut matching: Vec<(&PolicyRule, PolicyLevel)> = Vec::new();
        for rule in &self.rules {
            let applies_to_user = rule.user_id.as_deref().map_or(true, |u| u == user_id);
            if !applies_to_user {
                continue;
            }

            let matches = match rule.level {
                PolicyLevel::Database => rule.target == database_name || rule.target == db_or_schema,
                PolicyLevel::Schema => rule.target == db_or_schema || rule.target == database_name,
                PolicyLevel::Table => {
                    rule.target == *table
                        || rule.target == qualified_table
                        || (db_or_schema.is_empty() && rule.target == *table)
                }
            };

            if matches {
                matching.push((rule, rule.level));
            }
        }

        if matching.is_empty() {
            return PolicyOutcome::Deny(format!(
                "no policy matches table '{}'; default deny",
                qualified_table
            ));
        }

        // Most specific: take the highest level among matches.
        let max_level = matching.iter().map(|(_, l)| *l).max().unwrap();
        let at_max: Vec<_> = matching
            .iter()
            .filter(|(_, l)| *l == max_level)
            .map(|(r, _)| r.decision)
            .collect();

        // BLOCK overrides ALLOW at same specificity.
        if at_max.iter().any(|d| *d == PolicyDecision::Block) {
            return PolicyOutcome::Deny(format!(
                "table '{}' is blocked by policy (most specific match)",
                qualified_table
            ));
        }

        PolicyOutcome::Allow
    }
}

// -----------------------------------------------------------------------------
// Default demo policies
// -----------------------------------------------------------------------------

/// Build a default policy store for the demo: allow access to `customers` and `orders`.
/// Uses both database-level allow (for qualified refs like sql_proxy.customers) and
/// table-level allow (for unqualified refs like FROM customers).
pub fn default_demo_policies() -> PolicyStore {
    let mut store = PolicyStore::new();
    store.add(PolicyRule {
        level: PolicyLevel::Database,
        target: "sql_proxy".to_string(),
        decision: PolicyDecision::Allow,
        user_id: None,
    });
    for table in &["customers", "orders"] {
        store.add(PolicyRule {
            level: PolicyLevel::Table,
            target: (*table).to_string(),
            decision: PolicyDecision::Allow,
            user_id: None,
        });
    }
    store
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{analyze, AnalysisResult, StatementKind, TableRef};

    fn table_ref(table: &str, db: Option<&str>) -> TableRef {
        TableRef {
            database_or_schema: db.map(String::from),
            table: table.to_string(),
        }
    }

    #[test]
    fn default_deny_when_no_rule_matches() {
        let store = PolicyStore::new();
        let analysis = AnalysisResult {
            kind: StatementKind::Select,
            tables: vec![table_ref("customers", None)],
            columns: vec!["id".to_string(), "name".to_string()],
        };
        let out = store.evaluate(&analysis, "alice");
        assert!(matches!(out, PolicyOutcome::Deny(_)));
    }

    #[test]
    fn database_allow_permits_table() {
        let store = default_demo_policies();
        let analysis = AnalysisResult {
            kind: StatementKind::Select,
            tables: vec![table_ref("customers", Some("sql_proxy"))],
            columns: vec!["id".to_string()],
        };
        let out = store.evaluate(&analysis, "alice");
        assert!(matches!(out, PolicyOutcome::Allow));
    }

    #[test]
    fn table_block_overrides_database_allow() {
        let mut store = default_demo_policies();
        store.add(PolicyRule {
            level: PolicyLevel::Table,
            target: "customers".to_string(),
            decision: PolicyDecision::Block,
            user_id: None,
        });
        let analysis = AnalysisResult {
            kind: StatementKind::Select,
            tables: vec![table_ref("customers", Some("sql_proxy"))],
            columns: vec![],
        };
        let out = store.evaluate(&analysis, "alice");
        assert!(matches!(out, PolicyOutcome::Deny(_)));
    }

    #[test]
    fn allow_and_deny_integration() {
        let store = default_demo_policies();
        let a = analyze("SELECT id FROM customers").unwrap();
        assert!(matches!(store.evaluate(&a, "alice"), PolicyOutcome::Allow));

        let mut store_deny = PolicyStore::new();
        store_deny.add(PolicyRule {
            level: PolicyLevel::Table,
            target: "orders".to_string(),
            decision: PolicyDecision::Block,
            user_id: None,
        });
        store_deny.add(PolicyRule {
            level: PolicyLevel::Database,
            target: "sql_proxy".to_string(),
            decision: PolicyDecision::Allow,
            user_id: None,
        });
        let a2 = analyze("SELECT * FROM orders").unwrap();
        let out = store_deny.evaluate(&a2, "alice");
        assert!(matches!(out, PolicyOutcome::Deny(_)));
    }
}
