mod access;
mod checks;

use std::{env, error::Error, io, path::Path, time::Duration};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path as RoutePath, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use tokio::net::TcpListener;
use tower_http::{services::ServeDir, set_header::SetResponseHeaderLayer};
use utoipa::{OpenApi, ToSchema};

use access::{AccessPolicy, Role};
use checks::{Check, Checks};

#[derive(Clone)]
pub(crate) struct AppState {
    pool: PgPool,
    access: AccessPolicy,
}

#[derive(OpenApi)]
#[openapi(
    paths(
        health,
        list_checks,
        export_check,
        access::current_session,
        access::sign_in,
        access::sign_out
    ),
    components(schemas(Health, ApiError)),
    info(title = "Open Compliance API")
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
    let arguments: Vec<String> = env::args().skip(1).collect();
    if arguments == ["--print-openapi"] {
        println!("{}", Api::openapi().to_pretty_json()?);
        return Ok(());
    }
    let command = access_command(&arguments)?;

    tracing_subscriber::fmt().with_writer(io::stderr).init();
    let options = env::var("DATABASE_URL")?
        .parse::<PgConnectOptions>()?
        .options([("timezone", "UTC")]);
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(3))
        .connect_with(options)
        .await?;
    sqlx::migrate!().run(&pool).await?;

    if let Some(command) = command {
        match command {
            AccessCommand::Issue {
                workspace,
                member,
                role,
                check,
            } => {
                println!(
                    "{}",
                    access::issue_code(&pool, workspace, member, role, check).await?
                );
            }
            AccessCommand::Revoke { workspace, member } => {
                access::revoke(&pool, workspace, member).await?
            }
        }
        return Ok(());
    }

    let seed_demo = env::var("DEMO_DATA").is_ok_and(|value| value == "true");
    let access = AccessPolicy::new(
        &env::var("APP_ORIGIN").unwrap_or_else(|_| "http://127.0.0.1:3000".into()),
        seed_demo,
        env::var("PUBLIC_DEMO").is_ok_and(|value| value == "true"),
    )?;
    if seed_demo {
        checks::seed_demo(&pool).await?;
    }

    let bind = env::var("APP_BIND").unwrap_or_else(|_| "127.0.0.1:3000".into());
    let web_dist = env::var("WEB_DIST").unwrap_or_else(|_| "apps/web/dist".into());
    let listener = TcpListener::bind(bind).await?;
    tracing::info!(address = %listener.local_addr()?, "Listening");

    axum::serve(
        listener,
        app(AppState { pool, access }, Path::new(&web_dist)),
    )
    .with_graceful_shutdown(shutdown())
    .await?;
    Ok(())
}

enum AccessCommand<'a> {
    Issue {
        workspace: &'a str,
        member: &'a str,
        role: Role,
        check: Option<&'a str>,
    },
    Revoke {
        workspace: &'a str,
        member: &'a str,
    },
}

fn access_command(arguments: &[String]) -> io::Result<Option<AccessCommand<'_>>> {
    let valid_id = |value: &str| {
        !value.is_empty()
            && value.len() <= 64
            && value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    };
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: open-compliance-api [--print-openapi | issue-access <workspace> <member> operator | issue-access <workspace> <member> reviewer <check-id> | revoke-access <workspace> <member>]",
        )
    };
    match arguments {
        [] => Ok(None),
        [verb, workspace, member, role]
            if verb == "issue-access"
                && role == "operator"
                && valid_id(workspace)
                && valid_id(member) =>
        {
            Ok(Some(AccessCommand::Issue {
                workspace,
                member,
                role: Role::Operator,
                check: None,
            }))
        }
        [verb, workspace, member, role, check]
            if verb == "issue-access"
                && role == "reviewer"
                && valid_id(workspace)
                && valid_id(member)
                && !check.is_empty() =>
        {
            Ok(Some(AccessCommand::Issue {
                workspace,
                member,
                role: Role::Reviewer,
                check: Some(check),
            }))
        }
        [verb, workspace, member]
            if verb == "revoke-access" && valid_id(workspace) && valid_id(member) =>
        {
            Ok(Some(AccessCommand::Revoke { workspace, member }))
        }
        _ => Err(invalid()),
    }
}

fn app(state: AppState, web_dist: &Path) -> Router {
    let api = Router::new()
        .route("/health", get(health))
        .route("/checks", get(list_checks))
        .route(
            "/checks/{id}/export",
            post(export_check).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/session",
            get(access::current_session)
                .post(access::sign_in)
                .delete(access::sign_out)
                .layer(DefaultBodyLimit::max(1024)),
        )
        .fallback(api_not_found)
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .with_state(state);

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
async fn health(State(state): State<AppState>) -> Result<Json<HealthResponse>, ApiFailure> {
    sqlx::query("SELECT 1")
        .execute(&state.pool)
        .await
        .map_err(|_| {
            tracing::warn!("Database health check failed");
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
        (status = 401, description = "A session is required", body = ApiError),
        (status = 500, description = "Checks could not be read", body = ApiError)
    )
)]
async fn list_checks(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Checks>, ApiFailure> {
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    let member = if state.access.public_demo {
        None
    } else {
        access::member(&mut tx, &state.access, &headers).await?
    };
    let (workspace, reviewer) = match member.as_ref() {
        Some(member) => (member.workspace_id.as_str(), member.reviewer()),
        None if state.access.public_demo => (access::DEMO_WORKSPACE, None),
        None => return Err(api_error(StatusCode::UNAUTHORIZED, "sign_in_required")),
    };
    let checks = checks::read(&mut tx, workspace, reviewer, None)
        .await
        .map_err(access::unavailable)?;
    if let Some(member) = &member {
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "evidence_read",
            None,
        )
        .await
        .map_err(access::unavailable)?;
    }
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(Checks {
        checks,
        access: member,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ExportRequest {
    workspace_id: String,
}

#[utoipa::path(
    post,
    path = "/api/checks/{id}/export",
    params(("id" = String, Path, description = "Check identifier within the session workspace")),
    request_body = ExportRequest,
    responses(
        (status = 200, description = "Authorized check with its recorded observations", body = Check),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Check is unavailable in the session scope", body = ApiError),
        (status = 500, description = "Export could not be prepared", body = ApiError)
    )
)]
async fn export_check(
    State(state): State<AppState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    payload: Result<Json<ExportRequest>, JsonRejection>,
) -> Result<([(header::HeaderName, HeaderValue); 1], Json<Check>), ApiFailure> {
    if state.access.public_demo {
        return Err(api_error(StatusCode::UNAUTHORIZED, "sign_in_required"));
    }
    state.access.require_origin(&headers)?;
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    let member = access::member(&mut tx, &state.access, &headers)
        .await?
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "sign_in_required"))?;
    let Json(payload) =
        payload.map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_request"))?;
    if payload.workspace_id != member.workspace_id {
        return Err(api_error(StatusCode::NOT_FOUND, "not_found"));
    }
    let check = checks::read(&mut tx, &member.workspace_id, member.reviewer(), Some(&id))
        .await
        .map_err(access::unavailable)?
        .pop()
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "not_found"))?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "evidence_exported",
        Some(&id),
    )
    .await
    .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok((
        [(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=evidence.json"),
        )],
        Json(check),
    ))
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
        let access = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
        let app = app(AppState { pool, access }, dist.path());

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
