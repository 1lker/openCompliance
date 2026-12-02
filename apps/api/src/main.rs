mod checks;

use std::{env, error::Error, io, path::Path, time::Duration};

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderValue, StatusCode, header},
    routing::get,
};
use serde::Serialize;
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use tokio::net::TcpListener;
use tower_http::{services::ServeDir, set_header::SetResponseHeaderLayer};
use utoipa::{OpenApi, ToSchema};

use checks::Checks;

#[derive(OpenApi)]
#[openapi(
    paths(health, list_checks),
    components(schemas(Health, ApiError)),
    info(title = "Portable Compliance API")
)]
struct Api;

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
enum Health {
    Ok,
}

#[derive(Serialize, ToSchema)]
struct HealthResponse {
    status: Health,
}

#[derive(Serialize, ToSchema)]
struct ApiError {
    error: &'static str,
}

type ApiFailure = (StatusCode, Json<ApiError>);

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut arguments = env::args().skip(1);
    match (arguments.next().as_deref(), arguments.next()) {
        (Some("--print-openapi"), None) => {
            println!("{}", Api::openapi().to_pretty_json()?);
            return Ok(());
        }
        (None, None) => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "usage: portable-compliance-api [--print-openapi]",
            )
            .into());
        }
    }

    tracing_subscriber::fmt().init();
    let options = env::var("DATABASE_URL")?
        .parse::<PgConnectOptions>()?
        .options([("timezone", "UTC")]);
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(3))
        .connect_with(options)
        .await?;
    sqlx::migrate!().run(&pool).await?;

    if env::var("DEMO_DATA").is_ok_and(|value| value == "true") {
        checks::seed_demo(&pool).await?;
    }

    let bind = env::var("APP_BIND").unwrap_or_else(|_| "127.0.0.1:3000".into());
    let web_dist = env::var("WEB_DIST").unwrap_or_else(|_| "apps/web/dist".into());
    let listener = TcpListener::bind(bind).await?;
    tracing::info!(address = %listener.local_addr()?, "Listening");

    axum::serve(listener, app(pool, Path::new(&web_dist)))
        .with_graceful_shutdown(shutdown())
        .await?;
    Ok(())
}

fn app(pool: PgPool, web_dist: &Path) -> Router {
    let api = Router::new()
        .route("/health", get(health))
        .route("/checks", get(list_checks))
        .fallback(api_not_found)
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .with_state(pool);

    Router::new()
        .nest("/api", api)
        .fallback_service(ServeDir::new(web_dist))
}

#[utoipa::path(
    get,
    path = "/api/health",
    operation_id = "getHealth",
    responses(
        (status = 200, description = "Application and database are ready", body = HealthResponse),
        (status = 503, description = "Database is unavailable", body = ApiError)
    )
)]
async fn health(State(pool): State<PgPool>) -> Result<Json<HealthResponse>, ApiFailure> {
    sqlx::query("SELECT 1")
        .execute(&pool)
        .await
        .map_err(|error| {
            tracing::warn!(%error, "Database health check failed");
            api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable")
        })?;

    Ok(Json(HealthResponse { status: Health::Ok }))
}

#[utoipa::path(
    get,
    path = "/api/checks",
    operation_id = "listChecks",
    responses(
        (status = 200, description = "Checks with their recorded observations", body = Checks),
        (status = 500, description = "Checks could not be read", body = ApiError)
    )
)]
async fn list_checks(State(pool): State<PgPool>) -> Result<Json<Checks>, ApiFailure> {
    checks::read(&pool).await.map(Json).map_err(|error| {
        tracing::error!(%error, "Could not read checks");
        api_error(StatusCode::INTERNAL_SERVER_ERROR, "could_not_read_checks")
    })
}

async fn api_not_found() -> ApiFailure {
    api_error(StatusCode::NOT_FOUND, "not_found")
}

fn api_error(status: StatusCode, error: &'static str) -> ApiFailure {
    (status, Json(ApiError { error }))
}

async fn shutdown() {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = interrupt => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    let _ = interrupt.await;
}

#[cfg(test)]
mod tests {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode, header},
    };
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn routes_api_fallback_and_static_files_separately() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://dev@127.0.0.1/unused")
            .unwrap();
        let dist = tempfile::tempdir().unwrap();
        std::fs::write(dist.path().join("index.html"), "workspace").unwrap();
        let app = app(pool, dist.path());

        for (path, status, content_type, body) in [
            ("/", StatusCode::OK, Some("text/html"), "workspace"),
            ("/assets/missing.js", StatusCode::NOT_FOUND, None, ""),
            (
                "/api",
                StatusCode::NOT_FOUND,
                Some("application/json"),
                r#"{"error":"not_found"}"#,
            ),
            (
                "/api/missing",
                StatusCode::NOT_FOUND,
                Some("application/json"),
                r#"{"error":"not_found"}"#,
            ),
        ] {
            let response = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{path}");
            assert_eq!(
                response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                content_type,
                "{path}"
            );
            if path.starts_with("/api") {
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            }
            assert_eq!(
                to_bytes(response.into_body(), 1024).await.unwrap(),
                body,
                "{path}"
            );
        }
    }
}
