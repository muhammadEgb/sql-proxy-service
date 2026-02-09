// -----------------------------------------------------------------------------
// Module declarations
// -----------------------------------------------------------------------------
mod analysis;
mod api;
mod audit;
mod classification;
mod config;
mod execution;
mod policy;

use axum::{
    extract::State,
    http::StatusCode,
    routing::post,
    Json, Router,
};
use std::sync::Arc;
use sqlx::MySqlPool;

/// Shared app state: policy store, DB pool, and optional audit log path.
#[derive(Clone)]
struct AppState {
    policy: Arc<policy::PolicyStore>,
    pool: MySqlPool,
    audit_path: Option<std::path::PathBuf>,
}

#[tokio::main]
async fn main() {
    config::load();

    tracing_subscriber::fmt::init();
    let port = config::bind_port();
    let database_url = config::database_url();
    let pool = MySqlPool::connect(&database_url)
        .await
        .expect("connect to MySQL");
    let policy = Arc::new(policy::default_demo_policies());
    let audit_path = config::audit_log_path();
    let state = AppState {
        policy,
        pool,
        audit_path,
    };

    let app = Router::new()
        .route("/query", post(query_handler))
        .with_state(state);

    let addr = std::net::SocketAddr::from(([0, 0, 0, 0], port));
    println!("SQL Proxy Service listening on http://{}", addr);
    println!("  POST /query with body: {{ \"user_id\": \"alice\", \"sql\": \"SELECT ...\" }}");

    let listener = tokio::net::TcpListener::bind(addr).await.expect("bind");
    axum::serve(listener, app).await.expect("serve");
}

async fn query_handler(
    State(state): State<AppState>,
    Json(req): Json<api::QueryRequest>,
) -> (StatusCode, Json<api::QueryResponse>) {
    let audit_path = state.audit_path.as_deref();
    let result = api::handle_query(
        req,
        state.policy.as_ref(),
        Some(&state.pool),
        audit_path,
    )
    .await;
    (result.status, Json(result.response))
}
