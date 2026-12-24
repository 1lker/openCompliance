//! The Object Storage buckets of a tenancy as assets, from the listing the tests read.

use super::rules::Receipt;
use crate::asset_inventory::systems::{System, SystemListing};

/// Where a receipt keeps the buckets among its sources, in the order of the rules.
const BUCKETS: usize = 2;

/// Buckets of the one `region` the connector reads. A refusal may concern one compartment or one
/// bucket, so it leaves the listing incomplete like any other gap.
pub(super) fn listings(receipt: &Receipt, region: &str) -> Vec<SystemListing> {
    let source = &receipt.sources[BUCKETS];
    vec![SystemListing {
        service: "Oracle Object Storage",
        systems: source.gap.is_none().then(|| {
            source
                .facts
                .iter()
                .map(|bucket| System {
                    id: bucket.id.clone(),
                    name: bucket.name.clone(),
                    region: Some(region.to_owned()),
                })
                .collect()
        }),
    }]
}
