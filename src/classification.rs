//! Data classification: identify sensitive columns in result sets.
//!
//! Classifies by column name (and optionally value pattern). Required:
//! - email (and common variants) → PII.Email
//! - phone (and common variants) → PII.Phone

use serde::Serialize;
use std::collections::HashMap;

/// Classification label for sensitive data exposure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "PascalCase")]
pub enum DataClassification {
    #[serde(rename = "PII.Email")]
    PiiEmail,
    #[serde(rename = "PII.Phone")]
    PiiPhone,
}

impl DataClassification {
    pub fn as_str(&self) -> &'static str {
        match self {
            DataClassification::PiiEmail => "PII.Email",
            DataClassification::PiiPhone => "PII.Phone",
        }
    }
}

/// One classified column: name and its classification.
#[derive(Debug, Clone, Serialize)]
pub struct ColumnClassification {
    pub column: String,
    pub classification: DataClassification,
}

/// Classify columns in a result set. Uses column names (case-insensitive).
/// Returns only columns that match a known PII type.
pub fn classify_columns(
    columns: &[String],
    _rows: &[HashMap<String, serde_json::Value>],
) -> Vec<ColumnClassification> {
    let mut out = Vec::new();
    for col in columns {
        let normalized = col.to_lowercase().replace('-', "_").replace(' ', "_");
        if is_email_column(&normalized) {
            out.push(ColumnClassification {
                column: col.clone(),
                classification: DataClassification::PiiEmail,
            });
        } else if is_phone_column(&normalized) {
            out.push(ColumnClassification {
                column: col.clone(),
                classification: DataClassification::PiiPhone,
            });
        }
    }
    out
}

fn is_email_column(name: &str) -> bool {
    matches!(name, "email" | "e_mail" | "email_address" | "user_email" | "mail")
        || name.ends_with("_email")
        || name.ends_with(".email")
}

fn is_phone_column(name: &str) -> bool {
    matches!(
        name,
        "phone"
            | "phone_number"
            | "phonenumber"
            | "telephone"
            | "mobile"
            | "cell"
            | "cell_phone"
            | "contact_phone"
    ) || name.ends_with("_phone")
        || name.ends_with("_mobile")
        || name.ends_with(".phone")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_columns() {
        let cols = vec!["email".to_string(), "id".to_string(), "user_email".to_string()];
        let classified = classify_columns(&cols, &[]);
        assert_eq!(classified.len(), 2);
        assert!(classified.iter().any(|c| c.column == "email" && matches!(c.classification, DataClassification::PiiEmail)));
        assert!(classified.iter().any(|c| c.column == "user_email" && matches!(c.classification, DataClassification::PiiEmail)));
    }

    #[test]
    fn phone_columns() {
        let cols = vec!["phone".to_string(), "name".to_string(), "mobile".to_string()];
        let classified = classify_columns(&cols, &[]);
        assert_eq!(classified.len(), 2);
        assert!(classified.iter().any(|c| c.column == "phone" && matches!(c.classification, DataClassification::PiiPhone)));
        assert!(classified.iter().any(|c| c.column == "mobile" && matches!(c.classification, DataClassification::PiiPhone)));
    }
}
