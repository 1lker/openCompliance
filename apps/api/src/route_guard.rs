//! Who may call each API route. A route states its requirement where it is registered, through
//! [`ApiRoutes`] and the method builders below; `enforce` applies it before the handler runs, and
//! `access::guard` applies it again inside the handler's transaction. The registered list is what
//! the route matrix test walks. [`app`] is the only place the application's router is built.

use std::path::Path;

use axum::{
    Extension, Router,
    extract::Request,
    handler::Handler,
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{self, MethodRouter},
};
use tower_http::{
    services::{ServeDir, ServeFile},
    set_header::SetResponseHeaderLayer,
};

use crate::{
    ApiFailure, AppState,
    access::{self, Role},
    api_error,
};

/// The status a signed-in member gets on every route their role may not call.
pub(crate) const WRONG_ROLE: StatusCode = StatusCode::FORBIDDEN;

pub(crate) fn wrong_role() -> ApiFailure {
    api_error(WRONG_ROLE, "role_not_allowed")
}

pub(crate) const OPERATOR: Requirement = Requirement::Members(&[Role::Operator]);
pub(crate) const OPERATOR_OR_REVIEWER: Requirement =
    Requirement::Members(&[Role::Operator, Role::Reviewer]);
pub(crate) const ANY_MEMBER: Requirement = Requirement::Members(&[
    Role::Operator,
    Role::Reviewer,
    Role::Tester,
    Role::Participant,
]);

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Requirement {
    /// Serves callers without a session. The text says why the route needs none.
    Public(&'static str),
    /// A signed-in member of a private workspace in one of these roles.
    Members(&'static [Role]),
    /// `Members`, and in public demo mode anyone, who reads the demo workspace.
    MembersOrPublicDemo(&'static [Role]),
    /// `Members`, where the handler records a wrong role's attempt before refusing it with
    /// [`WRONG_ROLE`]; it reads the outcome from `access::guard_recording_refusal`.
    MembersRecordingRefusals(&'static [Role]),
}

impl Requirement {
    /// The roles admitted, or `None` for a route that needs no session.
    pub(crate) fn roles(self) -> Option<&'static [Role]> {
        match self {
            Self::Public(_) => None,
            Self::Members(roles)
            | Self::MembersOrPublicDemo(roles)
            | Self::MembersRecordingRefusals(roles) => Some(roles),
        }
    }
}

/// The requirement of the route being served, for the guard inside the handler.
#[derive(Clone, Copy)]
pub(crate) struct Admission {
    pub(crate) roles: &'static [Role],
    /// The method changes state: the guard holds the sign-in policy row in the transaction.
    pub(crate) write: bool,
    pub(crate) record_refusal: bool,
}

tokio::task_local! {
    static ADMISSION: Admission;
}

/// The admission of the route being served; `None` outside a declared route.
pub(crate) fn admission() -> Option<Admission> {
    ADMISSION.try_with(|admission| *admission).ok()
}

fn writes(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD)
}

async fn enforce(requirement: Requirement, request: Request, next: Next) -> Response {
    let Some(roles) = requirement.roles() else {
        return next.run(request).await;
    };
    let Some(state) = request.extensions().get::<AppState>().cloned() else {
        tracing::error!("A guarded route was served without the application state");
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "access_unavailable").into_response();
    };
    if matches!(requirement, Requirement::MembersOrPublicDemo(_)) && state.access.public_demo {
        return next.run(request).await;
    }
    let admission = Admission {
        roles,
        write: writes(request.method()),
        record_refusal: matches!(requirement, Requirement::MembersRecordingRefusals(_)),
    };
    match access::admit(&state, request.headers(), admission).await {
        Ok(()) => ADMISSION.scope(admission, next.run(request)).await,
        Err(failure) => failure.into_response(),
    }
}

/// One registered method of a route and what it requires.
#[derive(Clone, Debug)]
pub(crate) struct Declared {
    pub(crate) method: Method,
    pub(crate) path: String,
    pub(crate) requirement: Requirement,
}

/// The methods of one path, each with its requirement.
pub(crate) struct Endpoint {
    router: MethodRouter<AppState>,
    methods: Vec<(Method, Requirement)>,
}

fn method<H, T>(method: Method, requirement: Requirement, handler: H) -> Endpoint
where
    H: Handler<T, AppState>,
    T: 'static,
{
    let filter = routing::MethodFilter::try_from(method.clone())
        .expect("Guarded routes use standard methods");
    Endpoint {
        router: routing::on(filter, handler).layer(middleware::from_fn(
            move |request: Request, next: Next| enforce(requirement, request, next),
        )),
        methods: vec![(method, requirement)],
    }
}

pub(crate) fn get<H, T>(requirement: Requirement, handler: H) -> Endpoint
where
    H: Handler<T, AppState>,
    T: 'static,
{
    method(Method::GET, requirement, handler)
}

pub(crate) fn post<H, T>(requirement: Requirement, handler: H) -> Endpoint
where
    H: Handler<T, AppState>,
    T: 'static,
{
    method(Method::POST, requirement, handler)
}

pub(crate) fn put<H, T>(requirement: Requirement, handler: H) -> Endpoint
where
    H: Handler<T, AppState>,
    T: 'static,
{
    method(Method::PUT, requirement, handler)
}

pub(crate) fn delete<H, T>(requirement: Requirement, handler: H) -> Endpoint
where
    H: Handler<T, AppState>,
    T: 'static,
{
    method(Method::DELETE, requirement, handler)
}

impl Endpoint {
    fn and(mut self, other: Endpoint) -> Self {
        self.router = self.router.merge(other.router);
        self.methods.extend(other.methods);
        self
    }

    pub(crate) fn post<H, T>(self, requirement: Requirement, handler: H) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        self.and(post(requirement, handler))
    }

    pub(crate) fn delete<H, T>(self, requirement: Requirement, handler: H) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        self.and(delete(requirement, handler))
    }

    /// Applies a layer, such as a body limit, to every method of the path. It runs before the
    /// requirement is checked.
    pub(crate) fn layer<L>(mut self, layer: L) -> Self
    where
        L: tower::Layer<axum::routing::Route> + Clone + Send + Sync + 'static,
        L::Service: tower::Service<Request> + Clone + Send + Sync + 'static,
        <L::Service as tower::Service<Request>>::Response: IntoResponse + 'static,
        <L::Service as tower::Service<Request>>::Error: Into<std::convert::Infallible> + 'static,
        <L::Service as tower::Service<Request>>::Future: Send + 'static,
    {
        self.router = self.router.layer(layer);
        self
    }
}

/// The API router, built only from declared routes.
pub(crate) struct ApiRoutes {
    router: Router<AppState>,
    declared: Vec<Declared>,
}

impl ApiRoutes {
    pub(crate) fn new() -> Self {
        Self {
            router: Router::new(),
            declared: Vec::new(),
        }
    }

    pub(crate) fn route(mut self, path: &str, endpoint: Endpoint) -> Self {
        self.declared.extend(
            endpoint
                .methods
                .into_iter()
                .map(|(method, requirement)| Declared {
                    method,
                    path: path.to_owned(),
                    requirement,
                }),
        );
        self.router = self.router.route(path, endpoint.router);
        self
    }

    pub(crate) fn merge(mut self, other: ApiRoutes) -> Self {
        self.declared.extend(other.declared);
        self.router = self.router.merge(other.router);
        self
    }

    /// Every registered method and path under `/api`, with its requirement.
    pub(crate) fn declared(&self) -> &[Declared] {
        &self.declared
    }

    /// The application: the declared routes under `/api`, and the web app's files on every
    /// other path.
    fn into_app(self, state: AppState, web_dist: &Path) -> Router {
        let api = self
            .router
            .layer(Extension(state.clone()))
            .fallback(api_not_found)
            .layer(SetResponseHeaderLayer::overriding(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            ))
            .with_state(state);

        Router::new()
            .nest("/api", api)
            .nest_service("/assets", ServeDir::new(web_dist.join("assets")))
            .fallback_service(
                ServeDir::new(web_dist).fallback(ServeFile::new(web_dist.join("index.html"))),
            )
    }
}

async fn api_not_found() -> ApiFailure {
    api_error(StatusCode::NOT_FOUND, "not_found")
}

/// The application's router. Every API route in it comes from `api_routes`, so each one has a
/// declared requirement; no other code builds a router.
pub(crate) fn app(state: AppState, web_dist: &Path) -> Router {
    crate::api_routes(&state.access).into_app(state, web_dist)
}

/// Runs `future` as the handler of a declared route, for a test that calls a handler's
/// function directly instead of through the router.
#[cfg(test)]
pub(crate) async fn serving<F: std::future::Future>(
    access: &crate::access::AccessPolicy,
    method: Method,
    path: &str,
    future: F,
) -> F::Output {
    let requirement = crate::api_routes(access)
        .declared()
        .iter()
        .find(|route| route.method == method && route.path == path)
        .map(|route| route.requirement)
        .expect("the route is declared");
    let admission = Admission {
        roles: requirement.roles().expect("the route needs a session"),
        write: writes(&method),
        record_refusal: matches!(requirement, Requirement::MembersRecordingRefusals(_)),
    };
    ADMISSION.scope(admission, future).await
}

/// The path with every parameter replaced by `value`: the router and the contract may name the
/// same parameter differently (`{draft_id}` and `{draftId}`).
fn with_parameters(path: &str, value: &str) -> String {
    let mut replaced = String::with_capacity(path.len());
    let mut in_parameter = false;
    for character in path.chars() {
        match character {
            '{' => {
                in_parameter = true;
                replaced.push_str(value);
            }
            '}' => in_parameter = false,
            _ if in_parameter => {}
            _ => replaced.push(character),
        }
    }
    replaced
}

/// Adds to the contract the refusals the guard gives on each declared route: 401 without a
/// current session and [`WRONG_ROLE`] for a role the route does not admit.
pub(crate) fn document(contract: &mut utoipa::openapi::OpenApi, declared: &[Declared]) {
    use utoipa::openapi::{ContentBuilder, Ref, RefOr, ResponseBuilder, path::Operation};
    let refusal = |description: &str| {
        RefOr::T(
            ResponseBuilder::new()
                .description(description)
                .content(
                    "application/json",
                    ContentBuilder::new()
                        .schema(Some(Ref::from_schema_name("ApiError")))
                        .build(),
                )
                .build(),
        )
    };
    let add = |operation: &mut Operation, status: StatusCode, description: &str| {
        let responses = &mut operation.responses.responses;
        match responses.get_mut(status.as_str()) {
            Some(RefOr::T(response)) if !response.description.contains(description) => {
                response.description = format!(
                    "{}; or {}",
                    response.description,
                    description.to_lowercase()
                );
            }
            Some(_) => {}
            None => {
                responses.insert(status.as_str().to_owned(), refusal(description));
            }
        }
    };
    let documented: std::collections::HashMap<String, String> = contract
        .paths
        .paths
        .keys()
        .map(|path| (with_parameters(path, "{}"), path.clone()))
        .collect();
    for route in declared {
        if route.requirement.roles().is_none() {
            continue;
        }
        let Some(item) = documented
            .get(&with_parameters(&format!("/api{}", route.path), "{}"))
            .and_then(|path| contract.paths.paths.get_mut(path))
        else {
            continue;
        };
        let operation = match route.method {
            Method::GET => item.get.as_mut(),
            Method::POST => item.post.as_mut(),
            Method::PUT => item.put.as_mut(),
            Method::DELETE => item.delete.as_mut(),
            _ => None,
        };
        if let Some(operation) = operation {
            add(
                operation,
                StatusCode::UNAUTHORIZED,
                "A current session is required",
            );
            add(
                operation,
                WRONG_ROLE,
                "The route does not admit the member's role",
            );
        }
    }
}

#[cfg(test)]
mod tests;
