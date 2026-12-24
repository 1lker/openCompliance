//! The systems of a project as assets, from the listings the tests read.

use std::collections::BTreeSet;

use serde_json::Value;

use super::{
    collect::{Snapshot, service_is_enabled},
    essential_eight_constants::extract_zone,
    source::{Listing, SourceError},
};
use crate::asset_inventory::systems::{System, SystemListing};

/// The label Google puts on the virtual machine under a Google Kubernetes Engine node:
/// https://docs.cloud.google.com/kubernetes-engine/docs/how-to/creating-managing-labels
/// Nodes come and go with their cluster, which is the asset.
const GKE_NODE_LABEL: &str = "goog-gke-node";
/// BigQuery hides a dataset whose name starts so, which BigQuery makes for itself:
/// https://docs.cloud.google.com/bigquery/docs/datasets#hidden_datasets
const HIDDEN_DATASET_PREFIX: char = '_';

fn text(value: &Value) -> Option<&str> {
    value
        .as_str()
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// The region of a zone (`europe-west1-b`), or of a location that is a region already.
fn region(location: &str) -> String {
    let location = location.to_ascii_lowercase();
    match location.rsplit_once('-') {
        Some((region, zone))
            if region.contains('-')
                && zone.len() == 1
                && zone.bytes().all(|b| b.is_ascii_lowercase()) =>
        {
            region.to_owned()
        }
        _ => location,
    }
}

/// `path` inside the project. Google names a project by its ID or its number, so the project's
/// part of a full name is left out: the asset's account says which it is.
fn inside_project(name: &str) -> Option<&str> {
    name.strip_prefix("projects/")?
        .split_once('/')
        .map(|(_, path)| path)
}

/// A resource named `projects/<project>/locations/<location>/<collection>/<name>`.
fn located(item: &Value) -> Option<System> {
    let path = inside_project(text(&item["name"])?)?;
    let mut parts = path.split('/');
    let (Some("locations"), Some(location)) = (parts.next(), parts.next()) else {
        return None;
    };
    Some(System {
        id: path.to_owned(),
        name: path.rsplit('/').next()?.to_owned(),
        region: Some(region(location)),
    })
}

fn instance(item: &Value) -> Option<System> {
    let name = text(&item["name"])?;
    let zone = text(&item["zone"]).and_then(extract_zone)?;
    Some(System {
        // The number Google gives an instance: another one can take its name later.
        id: text(&item["id"])?.to_owned(),
        name: name.to_owned(),
        region: Some(region(&zone)),
    })
}

fn sql_instance(item: &Value) -> Option<System> {
    let name = text(&item["name"])?;
    Some(System {
        id: format!("instances/{name}"),
        name: name.to_owned(),
        region: text(&item["region"]).map(region),
    })
}

fn bucket(item: &Value) -> Option<System> {
    let name = text(&item["name"])?;
    Some(System {
        id: name.to_owned(),
        name: name.to_owned(),
        region: text(&item["location"]).map(region),
    })
}

fn dataset(item: &Value) -> Option<System> {
    let name = text(&item["datasetReference"]["datasetId"])?;
    Some(System {
        id: format!("datasets/{name}"),
        name: name.to_owned(),
        region: text(&item["location"]).map(region),
    })
}

fn cluster(item: &Value) -> Option<System> {
    let name = text(&item["name"])?;
    let location = text(&item["location"])?;
    Some(System {
        id: format!("locations/{location}/clusters/{name}"),
        name: name.to_owned(),
        region: Some(region(location)),
    })
}

fn app_engine_service(item: &Value) -> Option<System> {
    let name = text(&item["id"])?;
    Some(System {
        id: format!("services/{name}"),
        name: name.to_owned(),
        region: None,
    })
}

/// One product's listing. A project that does not use the product's API has none, which says
/// nothing about what was listed before; any other gap leaves it incomplete, also one in what
/// the listing `rests_on`.
fn listing(
    service: &'static str,
    listed: &Listing,
    rests_on: &[&Listing],
    keep: impl Fn(&Value) -> bool,
    system: impl Fn(&Value) -> Option<System>,
) -> Option<SystemListing> {
    if listed.gaps.contains(&SourceError::ApiDisabled) {
        return None;
    }
    let complete = std::iter::once(&listed)
        .chain(rests_on)
        .all(|listed| listed.gaps.is_empty() && listed.unreachable.is_empty());
    Some(SystemListing {
        service,
        systems: complete
            .then(|| {
                listed
                    .items
                    .iter()
                    .filter(|item| keep(item))
                    .map(system)
                    .collect()
            })
            .flatten(),
    })
}

pub(super) fn listings(snapshot: &Snapshot) -> Vec<SystemListing> {
    let all = |_: &Value| true;
    // The run asks nothing of a product whose API the project has turned off.
    let turned_off = |host: &str| {
        snapshot.enabled_services.gaps.is_empty()
            && !service_is_enabled(&snapshot.enabled_services, host)
    };
    let functions_off = turned_off("cloudfunctions.googleapis.com");
    // A 2nd gen function runs on a Cloud Run service of its own, which is not a second system.
    let behind_functions: BTreeSet<&str> = snapshot
        .cloud_functions
        .items
        .iter()
        .filter_map(|function| inside_project(text(&function["serviceConfig"]["service"])?))
        .collect();
    let is_service = |item: &Value| {
        !text(&item["name"])
            .and_then(inside_project)
            .is_some_and(|path| behind_functions.contains(path))
    };
    // Cloud Run is read one location at a time, and which of its services are functions comes from
    // the functions.
    let cloud_run = (!snapshot
        .cloud_run_locations
        .gaps
        .contains(&SourceError::ApiDisabled))
    .then(|| {
        listing(
            "Cloud Run",
            &snapshot.cloud_run_services,
            &[&snapshot.cloud_run_locations, &snapshot.cloud_functions],
            is_service,
            located,
        )
    })
    .flatten();
    [
        listing(
            "Compute Engine",
            &snapshot.compute_instances,
            &[],
            |item| item["labels"].get(GKE_NODE_LABEL).is_none(),
            instance,
        ),
        listing("Cloud SQL", &snapshot.sql_instances, &[], all, sql_instance),
        listing("Cloud Storage", &snapshot.buckets, &[], all, bucket),
        listing(
            "BigQuery",
            &snapshot.bq_datasets,
            &[],
            |item| {
                !text(&item["datasetReference"]["datasetId"])
                    .is_some_and(|name| name.starts_with(HIDDEN_DATASET_PREFIX))
            },
            dataset,
        ),
        cloud_run,
        listing(
            "Cloud Functions",
            &snapshot.cloud_functions,
            &[],
            all,
            located,
        )
        .filter(|_| !functions_off),
        listing(
            "App Engine",
            &snapshot.app_engine_services,
            &[],
            all,
            app_engine_service,
        )
        .filter(|_| !turned_off("appengine.googleapis.com")),
        listing(
            "Google Kubernetes Engine",
            &snapshot.gke_clusters,
            &[],
            all,
            cluster,
        )
        .filter(|_| !turned_off("container.googleapis.com")),
    ]
    .into_iter()
    .flatten()
    .collect()
}
