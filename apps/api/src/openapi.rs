//! Assembled OpenAPI specification and deterministic JSON formatting.

macro_rules! define_openapi {
    (
        $vis:vis struct $name:ident ($spec:literal);
        paths( $( $( $seg:ident )::+ ),* $(,)? )
        $( , components(schemas( $( $( $schema_seg:ident )::+ ),* $(,)? )) )?
        $( , info(title = $title:tt) )?
        $(,)?
    ) => {
        #[derive(utoipa::OpenApi)]
        #[openapi(
            paths( $( $( $seg )::+ ),* )
            $( , components(schemas( $( $( $schema_seg )::+ ),* )) )?
            $( , info(title = $title) )?
        )]
        $vis struct $name;

        #[cfg(test)]
        impl $name {
            pub(super) fn documented_routes() -> Vec<$crate::openapi::DocumentedRoute> {
                let mut routes = Vec::new();
                $(
                    {
                        #[derive(utoipa::OpenApi)]
                        #[openapi(paths( $( $seg )::+ ))]
                        struct Single;
                        $crate::openapi::push_documented_routes(
                            &mut routes,
                            $spec,
                            stringify!($( $seg )::+),
                            $crate::openapi::handler_type_name(&$( $seg )::+),
                            <Single as utoipa::OpenApi>::openapi(),
                        );
                    }
                )*
                routes
            }
        }
    };
}

mod audit;
mod connectors;
mod controls;
mod remediation;
mod system;
pub(crate) mod v1;
mod views;

use std::io;

use utoipa::OpenApi;

use crate::{access::AccessPolicy, evidence_retention, limits, route_guard, router::api_routes};

pub(crate) struct Api;

impl OpenApi for Api {
    fn openapi() -> utoipa::openapi::OpenApi {
        let mut doc = system::SystemApi::openapi();
        // `utoipa::openapi::OpenApi::merge` retains existing schema keys (first-write-wins):
        // merge `audit` before `controls` so `vendors::ReviewState` (4 variants) wins over
        // `control_register::ReviewState` (3 variants), and `remediation` before `connectors`
        // so `remediation_tasks::store::HistoryKind` (5 variants) wins over
        // `github_remediation_store::HistoryKind` (2 variants).
        doc.merge(audit::AuditApi::openapi());
        doc.merge(remediation::RemediationApi::openapi());
        doc.merge(controls::ControlsApi::openapi());
        doc.merge(views::ViewsApi::openapi());
        doc.merge(connectors::ConnectorsApi::openapi());
        doc
    }
}

/// The published API contract: every documented route, with the refusals its declared
/// requirement adds.
pub(crate) fn contract() -> io::Result<utoipa::openapi::OpenApi> {
    let mut access = AccessPolicy::new("http://127.0.0.1:3000", false, false)?;
    access.approval_example = true;
    access.multi_workspace = true;
    access.signup_open = true;
    let mut contract = Api::openapi();
    route_guard::document(&mut contract, api_routes(&access).declared());
    limits::document(&mut contract);
    evidence_retention::document_limits(&mut contract);
    Ok(contract)
}

/// Formats an OpenAPI document deterministically, sorting top-level `x-*` extensions in a
/// `serde_json::Map` (`BTreeMap`) so `utoipa`'s `HashMap`-backed `Extensions` never flips key
/// order across runs.
pub(crate) fn format_contract_pretty(mut spec: utoipa::openapi::OpenApi) -> io::Result<String> {
    let extensions = spec
        .extensions
        .take()
        .map(|ext| match serde_json::to_value(ext) {
            Ok(serde_json::Value::Object(map)) => Ok(map),
            Ok(_) => Err(io::Error::other(
                "OpenAPI extensions did not serialize as object",
            )),
            Err(error) => Err(io::Error::other(error)),
        })
        .transpose()?;
    let Some(extensions) = extensions else {
        return Ok(spec.to_pretty_json()?);
    };
    #[derive(serde::Serialize)]
    struct OrderedOpenApi {
        #[serde(flatten)]
        spec: utoipa::openapi::OpenApi,
        #[serde(flatten)]
        extensions: serde_json::Map<String, serde_json::Value>,
    }
    serde_json::to_string_pretty(&OrderedOpenApi { spec, extensions }).map_err(io::Error::other)
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DocumentedRoute {
    pub(crate) spec: &'static str,
    pub(crate) entry: &'static str,
    pub(crate) handler: &'static str,
    pub(crate) method: String,
    pub(crate) path: String,
}

#[cfg(test)]
fn handler_type_name<F>(_: &F) -> &'static str {
    std::any::type_name::<F>()
}

#[cfg(test)]
fn push_documented_routes(
    out: &mut Vec<DocumentedRoute>,
    spec: &'static str,
    entry: &'static str,
    handler: &'static str,
    doc: utoipa::openapi::OpenApi,
) {
    let before = out.len();
    for (path, item) in doc.paths.paths {
        for (method, operation) in [
            ("GET", &item.get),
            ("POST", &item.post),
            ("PUT", &item.put),
            ("DELETE", &item.delete),
            ("PATCH", &item.patch),
        ] {
            if operation.is_some() {
                out.push(DocumentedRoute {
                    spec,
                    entry,
                    handler,
                    method: method.to_owned(),
                    path: path.clone(),
                });
            }
        }
    }
    assert!(
        out.len() > before,
        "{spec} OpenAPI entry `{entry}` ({handler}) produced no OpenAPI operations"
    );
}

#[cfg(test)]
pub(crate) fn documented_routes() -> Vec<DocumentedRoute> {
    let mut routes = Vec::new();
    routes.extend(system::SystemApi::documented_routes());
    routes.extend(audit::AuditApi::documented_routes());
    routes.extend(remediation::RemediationApi::documented_routes());
    routes.extend(controls::ControlsApi::documented_routes());
    routes.extend(views::ViewsApi::documented_routes());
    routes.extend(connectors::ConnectorsApi::documented_routes());
    routes
}
