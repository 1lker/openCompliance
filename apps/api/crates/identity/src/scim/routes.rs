use super::*;
#[utoipa::path(get, path="/api/v1/scim/v2/{workspace}/Users", operation_id="list_users", params(("workspace" = String, Path)),
    security(("apiToken" = [])),
    responses((status=200, description="SCIM 2.0 Users"),
        (status=400,description="Invalid SCIM request or filter"),
        (status=401,description="Missing or invalid bearer token"),
        (status=403,description="SCIM scope required or protected token owner"),
        (status=404,description="Workspace or resource unavailable"),
        (status=409,description="Duplicate identity or conflicting membership"),
        (status=413,description="Payload exceeds 256 KiB"),
        (status=429,description="Token request limit reached")
    ))]
pub async fn list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<Params>,
    query: Result<Query<Page>, QueryRejection>,
) -> Result<Response, AppError> {
    serve(state, headers, path, query, Kind::Users, Action::List).await
}

#[utoipa::path(post, path="/api/v1/scim/v2/{workspace}/Users", operation_id="create_user", params(("workspace" = String, Path)),
    security(("apiToken" = [])),
    responses((status=201, description="SCIM 2.0 Users"),
        (status=400,description="Invalid SCIM request or filter"),
        (status=401,description="Missing or invalid bearer token"),
        (status=403,description="SCIM scope required or protected token owner"),
        (status=404,description="Workspace or resource unavailable"),
        (status=409,description="Duplicate identity or conflicting membership"),
        (status=413,description="Payload exceeds 256 KiB"),
        (status=429,description="Token request limit reached")
    ))]
pub async fn create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<Params>,
    query: Result<Query<Page>, QueryRejection>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Response, AppError> {
    serve(
        state,
        headers,
        path,
        query,
        Kind::Users,
        Action::Create(body.map_err(payload_error)?.0),
    )
    .await
}

#[utoipa::path(get, path="/api/v1/scim/v2/{workspace}/Users/{id}", operation_id="read_user", params(("workspace" = String, Path), ("id" = String, Path)),
    security(("apiToken" = [])),
    responses((status=200, description="SCIM 2.0 Users"),
        (status=400,description="Invalid SCIM request or filter"),
        (status=401,description="Missing or invalid bearer token"),
        (status=403,description="SCIM scope required or protected token owner"),
        (status=404,description="Workspace or resource unavailable"),
        (status=409,description="Duplicate identity or conflicting membership"),
        (status=413,description="Payload exceeds 256 KiB"),
        (status=429,description="Token request limit reached")
    ))]
pub async fn read_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<Params>,
    query: Result<Query<Page>, QueryRejection>,
) -> Result<Response, AppError> {
    serve(state, headers, path, query, Kind::Users, Action::Read).await
}

#[utoipa::path(put, path="/api/v1/scim/v2/{workspace}/Users/{id}", operation_id="replace_user", params(("workspace" = String, Path), ("id" = String, Path)),
    security(("apiToken" = [])),
    responses((status=200, description="SCIM 2.0 Users"),
        (status=400,description="Invalid SCIM request or filter"),
        (status=401,description="Missing or invalid bearer token"),
        (status=403,description="SCIM scope required or protected token owner"),
        (status=404,description="Workspace or resource unavailable"),
        (status=409,description="Duplicate identity or conflicting membership"),
        (status=413,description="Payload exceeds 256 KiB"),
        (status=429,description="Token request limit reached")
    ))]
pub async fn replace_user(
    State(state): State<AppState>,
    mailer: Option<Extension<Mailer>>,
    headers: HeaderMap,
    Path(path): Path<Params>,
    query: Result<Query<Page>, QueryRejection>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Response, AppError> {
    serve_and_tell(
        state,
        mailer,
        headers,
        path,
        query,
        Kind::Users,
        Action::Replace(body.map_err(payload_error)?.0),
    )
    .await
}

#[utoipa::path(patch, path="/api/v1/scim/v2/{workspace}/Users/{id}", operation_id="patch_user", params(("workspace" = String, Path), ("id" = String, Path)),
    security(("apiToken" = [])),
    responses((status=200, description="SCIM 2.0 Users"),
        (status=400,description="Invalid SCIM request or filter"),
        (status=401,description="Missing or invalid bearer token"),
        (status=403,description="SCIM scope required or protected token owner"),
        (status=404,description="Workspace or resource unavailable"),
        (status=409,description="Duplicate identity or conflicting membership"),
        (status=413,description="Payload exceeds 256 KiB"),
        (status=429,description="Token request limit reached")
    ))]
pub async fn patch_user(
    State(state): State<AppState>,
    mailer: Option<Extension<Mailer>>,
    headers: HeaderMap,
    Path(path): Path<Params>,
    query: Result<Query<Page>, QueryRejection>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Response, AppError> {
    serve_and_tell(
        state,
        mailer,
        headers,
        path,
        query,
        Kind::Users,
        Action::Patch(body.map_err(payload_error)?.0),
    )
    .await
}

#[utoipa::path(delete, path="/api/v1/scim/v2/{workspace}/Users/{id}", operation_id="delete_user", params(("workspace" = String, Path), ("id" = String, Path)),
    security(("apiToken" = [])),
    responses((status=204, description="SCIM 2.0 Users"),
        (status=400,description="Invalid SCIM request or filter"),
        (status=401,description="Missing or invalid bearer token"),
        (status=403,description="SCIM scope required or protected token owner"),
        (status=404,description="Workspace or resource unavailable"),
        (status=409,description="Duplicate identity or conflicting membership"),
        (status=413,description="Payload exceeds 256 KiB"),
        (status=429,description="Token request limit reached")
    ))]
pub async fn delete_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<Params>,
    query: Result<Query<Page>, QueryRejection>,
) -> Result<Response, AppError> {
    serve(state, headers, path, query, Kind::Users, Action::Delete).await
}

#[utoipa::path(get, path="/api/v1/scim/v2/{workspace}/Groups", operation_id="list_groups", params(("workspace" = String, Path)),
    security(("apiToken" = [])),
    responses((status=200, description="SCIM 2.0 Groups"),
        (status=400,description="Invalid SCIM request or filter"),
        (status=401,description="Missing or invalid bearer token"),
        (status=403,description="SCIM scope required or protected token owner"),
        (status=404,description="Workspace or resource unavailable"),
        (status=409,description="Duplicate identity or conflicting membership"),
        (status=413,description="Payload exceeds 256 KiB"),
        (status=429,description="Token request limit reached")
    ))]
pub async fn list_groups(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<Params>,
    query: Result<Query<Page>, QueryRejection>,
) -> Result<Response, AppError> {
    serve(state, headers, path, query, Kind::Groups, Action::List).await
}

#[utoipa::path(post, path="/api/v1/scim/v2/{workspace}/Groups", operation_id="create_group", params(("workspace" = String, Path)),
    security(("apiToken" = [])),
    responses((status=201, description="SCIM 2.0 Groups"),
        (status=400,description="Invalid SCIM request or filter"),
        (status=401,description="Missing or invalid bearer token"),
        (status=403,description="SCIM scope required or protected token owner"),
        (status=404,description="Workspace or resource unavailable"),
        (status=409,description="Duplicate identity or conflicting membership"),
        (status=413,description="Payload exceeds 256 KiB"),
        (status=429,description="Token request limit reached")
    ))]
pub async fn create_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<Params>,
    query: Result<Query<Page>, QueryRejection>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Response, AppError> {
    serve(
        state,
        headers,
        path,
        query,
        Kind::Groups,
        Action::Create(body.map_err(payload_error)?.0),
    )
    .await
}

#[utoipa::path(get, path="/api/v1/scim/v2/{workspace}/Groups/{id}", operation_id="read_group", params(("workspace" = String, Path), ("id" = String, Path)),
    security(("apiToken" = [])),
    responses((status=200, description="SCIM 2.0 Groups"),
        (status=400,description="Invalid SCIM request or filter"),
        (status=401,description="Missing or invalid bearer token"),
        (status=403,description="SCIM scope required or protected token owner"),
        (status=404,description="Workspace or resource unavailable"),
        (status=409,description="Duplicate identity or conflicting membership"),
        (status=413,description="Payload exceeds 256 KiB"),
        (status=429,description="Token request limit reached")
    ))]
pub async fn read_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<Params>,
    query: Result<Query<Page>, QueryRejection>,
) -> Result<Response, AppError> {
    serve(state, headers, path, query, Kind::Groups, Action::Read).await
}

#[utoipa::path(put, path="/api/v1/scim/v2/{workspace}/Groups/{id}", operation_id="replace_group", params(("workspace" = String, Path), ("id" = String, Path)),
    security(("apiToken" = [])),
    responses((status=200, description="SCIM 2.0 Groups"),
        (status=400,description="Invalid SCIM request or filter"),
        (status=401,description="Missing or invalid bearer token"),
        (status=403,description="SCIM scope required or protected token owner"),
        (status=404,description="Workspace or resource unavailable"),
        (status=409,description="Duplicate identity or conflicting membership"),
        (status=413,description="Payload exceeds 256 KiB"),
        (status=429,description="Token request limit reached")
    ))]
pub async fn replace_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<Params>,
    query: Result<Query<Page>, QueryRejection>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Response, AppError> {
    serve(
        state,
        headers,
        path,
        query,
        Kind::Groups,
        Action::Replace(body.map_err(payload_error)?.0),
    )
    .await
}

#[utoipa::path(patch, path="/api/v1/scim/v2/{workspace}/Groups/{id}", operation_id="patch_group", params(("workspace" = String, Path), ("id" = String, Path)),
    security(("apiToken" = [])),
    responses((status=200, description="SCIM 2.0 Groups"),
        (status=400,description="Invalid SCIM request or filter"),
        (status=401,description="Missing or invalid bearer token"),
        (status=403,description="SCIM scope required or protected token owner"),
        (status=404,description="Workspace or resource unavailable"),
        (status=409,description="Duplicate identity or conflicting membership"),
        (status=413,description="Payload exceeds 256 KiB"),
        (status=429,description="Token request limit reached")
    ))]
pub async fn patch_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<Params>,
    query: Result<Query<Page>, QueryRejection>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Response, AppError> {
    serve(
        state,
        headers,
        path,
        query,
        Kind::Groups,
        Action::Patch(body.map_err(payload_error)?.0),
    )
    .await
}

#[utoipa::path(delete, path="/api/v1/scim/v2/{workspace}/Groups/{id}", operation_id="delete_group", params(("workspace" = String, Path), ("id" = String, Path)),
    security(("apiToken" = [])),
    responses((status=204, description="SCIM 2.0 Groups"),
        (status=400,description="Invalid SCIM request or filter"),
        (status=401,description="Missing or invalid bearer token"),
        (status=403,description="SCIM scope required or protected token owner"),
        (status=404,description="Workspace or resource unavailable"),
        (status=409,description="Duplicate identity or conflicting membership"),
        (status=413,description="Payload exceeds 256 KiB"),
        (status=429,description="Token request limit reached")
    ))]
pub async fn delete_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<Params>,
    query: Result<Query<Page>, QueryRejection>,
) -> Result<Response, AppError> {
    serve(state, headers, path, query, Kind::Groups, Action::Delete).await
}
