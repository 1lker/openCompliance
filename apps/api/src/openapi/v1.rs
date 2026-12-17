//! Public projection of the token API, shared by the HTTP endpoint and release builds.

use std::{io, sync::LazyLock};

use axum::{
    Extension,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::{Map, Value, json};

use crate::route_guard::{API_TOKEN_SCHEME, CAPABILITY_EXTENSION, StaticPublicDocument};

#[utoipa::path(
    get, path = "/api/v1/openapi.json", operation_id = "getTokenApiContract",
    responses((status = 200, description = "OpenAPI document for bearer-token operations", body = Object))
)]
pub(crate) async fn document() -> Response {
    static DOCUMENT: LazyLock<io::Result<String>> = LazyLock::new(json);
    match &*DOCUMENT {
        Ok(body) => (
            Extension(StaticPublicDocument),
            [(header::CONTENT_TYPE, "application/json")],
            body.as_str(),
        )
            .into_response(),
        Err(error) => {
            tracing::error!(%error, "Could not build the token API contract");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

pub(crate) fn json() -> io::Result<String> {
    let mut contract = super::contract()?;
    contract
        .paths
        .paths
        .retain(|path, _| path.starts_with("/api/v1/"));
    let mut full = serde_json::to_value(contract)?;
    let mut paths = Map::new();
    for (path, item) in full["paths"].as_object_mut().unwrap() {
        let mut methods = Map::new();
        for (method, operation) in item.as_object_mut().unwrap() {
            let Some(scope) = operation[CAPABILITY_EXTENSION]
                .as_str()
                .and_then(|label| label.strip_prefix("api_token:"))
            else {
                continue;
            };
            // HTTP bearer requirements use an empty array. The scope is a token property.
            operation["x-required-scope"] = json!(scope);
            // Keep client class names independent of Rust module paths.
            operation["tags"] = json!(["Token"]);
            operation.as_object_mut().unwrap().remove("servers");
            methods.insert(method.clone(), operation.take());
        }
        if !methods.is_empty() {
            paths.insert(path.clone(), Value::Object(methods));
        }
    }
    let paths = Value::Object(paths);
    let mut schemas = Map::new();
    collect_schemas(&paths, &full, &mut schemas)?;
    let spec = json!({
        "openapi": full["openapi"],
        "info": {
            "title": "Open Compliance Token API",
            "version": "1.0.0",
            "license": {"name": "Apache-2.0", "identifier": "Apache-2.0"},
            "contact": {
                "name": "Open Compliance contributors",
                "url": "https://github.com/1lker/openCompliance"
            }
        },
        "paths": paths,
        "components": {
            "securitySchemes": {
                (API_TOKEN_SCHEME): full["components"]["securitySchemes"][API_TOKEN_SCHEME]
            },
            "schemas": schemas
        }
    });
    Ok(serde_json::to_string(&spec)?)
}

// Mark before descending so recursive schemas terminate and original names survive.
fn collect_schemas(
    value: &Value,
    full: &Value,
    schemas: &mut Map<String, Value>,
) -> io::Result<()> {
    match value {
        Value::Object(fields) => {
            if let Some(reference) = fields.get("$ref").and_then(Value::as_str) {
                let name = reference
                    .strip_prefix("#/components/schemas/")
                    .ok_or_else(|| io::Error::other("unexpected token API reference"))?;
                if !schemas.contains_key(name) {
                    let schema = full["components"]["schemas"]
                        .get(name)
                        .ok_or_else(|| io::Error::other("missing token API schema"))?;
                    schemas.insert(name.to_owned(), schema.clone());
                    collect_schemas(schema, full, schemas)?;
                }
            }
            for child in fields.values() {
                collect_schemas(child, full, schemas)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_schemas(item, full, schemas)?;
            }
        }
        _ => {}
    }
    Ok(())
}
