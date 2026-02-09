pub fn load() {
    let _env = dotenvy::dotenv();
}

pub fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(| _env | {"mysql://user1:p4user1@localhost/sql_proxy".to_string()})
}

pub fn bind_port() -> u16 {
    std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3000)
}

/// If set, audit records are appended to this file; otherwise they go to stdout.
pub fn audit_log_path() -> Option<std::path::PathBuf> {
    std::env::var("AUDIT_LOG").ok().map(std::path::PathBuf::from)
}