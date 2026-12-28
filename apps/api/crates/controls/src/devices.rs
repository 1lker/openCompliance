//! Device posture per person: every managed device the connected device managers (Fleet, Intune,
//! Jamf Pro, Kandji, JumpCloud) list, with whether its disk is encrypted, its screen locks and its
//! firewall and antivirus are on, and the person of the people directory it is assigned to.
//!
//! A device's assigned user is stored only as the digest of their email
//! (`device_roster::owner_digest`); a device is a person's when that digest equals the digest of
//! the person's email. Disk encryption is what the connector's own disk encryption check decides
//! for the device: a device it does not decide (not seen within the operator's window, out of
//! scope, not reported) is not met, and a device of a source whose last read was incomplete never
//! counts as meeting its checks. Few device managers state all four settings. A device is judged on
//! those its manager is able to state, and one of them left out is never read as met; the register
//! says on each device which settings are not reported.

use std::collections::BTreeMap;

use axum::{
    Json,
    extract::{Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use open_compliance_connectors::{
    connector_contract::Provider,
    device_roster::{self, Setting},
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as SqlJson};
use utoipa::{IntoParams, ToSchema};

use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    control_register::policies::audience::ensure_workspace_members_present_in_tx,
    errors,
    limits::TITLE_MAX,
    validation,
};

pub mod statements;

const PAGE_SIZE: usize = 50;

/// Where a device stands on the security settings its device manager reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStanding {
    /// Every setting the device manager is able to state is reported and met, and its source read in
    /// full. A setting it cannot state is null and is not judged.
    Meets,
    /// A reported setting is not met.
    Attention,
    /// Every reported setting is met, but one the device manager is able to state is missing.
    PartlyReported,
    /// No setting is reported, or the source's last read was incomplete.
    NotReported,
}

/// Which devices the register lists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeviceFilter {
    #[default]
    All,
    Attention,
    PartlyReported,
    NotReported,
    Meets,
    /// Devices whose assigned user is no one in the people directory.
    Unassigned,
}

/// The person of the directory a device is assigned to.
#[derive(Clone, Debug, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceOwner {
    /// The directory person's ID.
    pub id: String,
    pub display_name: String,
    #[schema(required = true)]
    pub email: Option<String>,
}

/// One managed device with what its device manager reports.
#[derive(Clone, Debug, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PostureDevice {
    pub provider: Provider,
    /// The device manager, as operators name it.
    pub source: String,
    /// The device manager's own ID for the device.
    pub device_id: String,
    #[schema(required = true)]
    pub name: Option<String>,
    #[schema(required = true)]
    pub serial_number: Option<String>,
    pub platform: device_roster::Platform,
    #[schema(required = true)]
    pub os_version: Option<String>,
    #[schema(required = true)]
    pub last_seen_at: Option<DateTime<Utc>>,
    /// The person the device is assigned to; null when the device manager names no user, or one
    /// who is not in the people directory.
    #[schema(required = true)]
    pub owner: Option<DeviceOwner>,
    /// Whether the device manager names a user for the device. Fleet and JumpCloud never do; an
    /// Intune device names its user by `userPrincipalName`, which may differ from the person's email.
    pub user_named: bool,
    /// The connector's disk encryption verdict for the device; null when its check does not decide
    /// the device (not seen within the operator's window, out of scope, or not reported).
    #[schema(required = true)]
    pub disk_encrypted: Option<bool>,
    /// Whether the device locks itself after inactivity as its device manager requires; false also
    /// when it locks later than required. Null when the manager does not state it or has not seen the
    /// device within the operator's window. The same holds for the next two.
    #[schema(required = true)]
    pub screen_lock: Option<bool>,
    #[schema(required = true)]
    pub firewall: Option<bool>,
    /// Whether an antivirus is in place as required; false also when it is out of date.
    #[schema(required = true)]
    pub antivirus: Option<bool>,
    /// The settings that are null because the device reported them before the operator's window.
    pub outdated: Vec<Setting>,
    /// The settings that are null because the connector's tests miss a setting an operator fills in.
    pub needs_setup: Vec<Setting>,
    /// The settings that are null because the settings of the connector's tests leave the device out.
    pub left_out: Vec<Setting>,
    /// The settings this device manager is able to report for the device, whether or not it did.
    pub reportable: Vec<Setting>,
    pub standing: DeviceStanding,
    /// False when the source's last read was incomplete: the device is as of its last full read.
    pub source_complete: bool,
}

/// A connected device manager and when it last read its devices.
#[derive(Clone, Debug, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSource {
    pub provider: Provider,
    pub label: String,
    pub as_of: DateTime<Utc>,
    pub complete: bool,
}

/// Counts over every device of the register, before any filter.
#[derive(Clone, Copy, Debug, Default, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSummary {
    pub total: i64,
    pub meets: i64,
    pub attention: i64,
    pub partly_reported: i64,
    pub not_reported: i64,
    pub unassigned: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRegisterPage {
    pub access: Member,
    pub devices: Vec<PostureDevice>,
    pub sources: Vec<DeviceSource>,
    pub summary: DeviceSummary,
    /// Devices matching the filter.
    pub total: i64,
    pub page: i64,
    pub page_size: i64,
}

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct DeviceRegisterQuery {
    /// Search a device name, serial number, OS version, or its person's name or email.
    pub q: Option<String>,
    /// `all` (default), `attention`, `partly_reported`, `not_reported`, `meets` or `unassigned`.
    #[param(inline)]
    pub standing: Option<DeviceFilter>,
    /// Only the devices of this directory person.
    pub person: Option<String>,
    /// 1-based page of up to 50 devices.
    pub page: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MyDevices {
    pub access: Member,
    /// The devices assigned to the signed-in member's work email.
    pub devices: Vec<PostureDevice>,
    /// Their own computer as they state it; null when they are not asked and stated nothing.
    #[schema(required = true)]
    pub own_computer: Option<statements::OwnComputer>,
}

#[derive(FromRow)]
struct RosterRow {
    provider: String,
    as_of: DateTime<Utc>,
    complete: bool,
    roster: SqlJson<device_roster::Roster>,
    postures: SqlJson<Vec<device_roster::StoredPosture>>,
}

#[derive(FromRow)]
struct PersonRow {
    id: i64,
    display_name: String,
    email: Option<String>,
    digest: String,
}

/// Where a device stands on its disk encryption and the settings its manager is able to state
/// (`reportable`). Any setting reported as off needs attention, whoever reports it.
fn standing(device: &PostureDevice) -> DeviceStanding {
    let every = [
        device.disk_encrypted,
        device.screen_lock,
        device.firewall,
        device.antivirus,
    ];
    let expected = device.reportable.iter().map(|setting| match setting {
        Setting::ScreenLock => device.screen_lock,
        Setting::Firewall => device.firewall,
        Setting::Antivirus => device.antivirus,
    });
    if every.contains(&Some(false)) {
        DeviceStanding::Attention
    } else if !device.source_complete || every.iter().all(Option::is_none) {
        DeviceStanding::NotReported
    } else if device.disk_encrypted.is_none() || expected.into_iter().any(|value| value.is_none()) {
        DeviceStanding::PartlyReported
    } else {
        DeviceStanding::Meets
    }
}

/// Every device of the connected device managers of the member's workspace, with its owner when
/// `people` holds the digest of its assigned user, ordered by owner, then device name.
pub(crate) async fn read_devices(
    connection: &mut PgConnection,
    workspace: &str,
    people: &BTreeMap<String, DeviceOwner>,
) -> Result<(Vec<(PostureDevice, Option<String>)>, Vec<DeviceSource>), AppError> {
    let rows = sqlx::query_as::<_, RosterRow>(
        "SELECT dr.provider, dr.as_of, dr.complete, dr.roster, dr.postures
         FROM device_rosters dr
         LEFT JOIN connector_inventory ci
           ON ci.workspace_id = dr.workspace_id AND ci.provider = dr.provider
         WHERE dr.workspace_id = $1 AND ci.disconnected_at IS NULL
         ORDER BY dr.provider",
    )
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut devices = Vec::new();
    let mut sources = Vec::new();
    for row in rows {
        let Some(provider) = Provider::parse(&row.provider) else {
            continue;
        };
        let label = device_roster::source_name(provider).to_owned();
        sources.push(DeviceSource {
            provider,
            label: label.clone(),
            as_of: row.as_of,
            complete: row.complete,
        });
        let postures: BTreeMap<&str, &device_roster::StoredPosture> = row
            .postures
            .0
            .iter()
            .map(|posture| (posture.device_id.as_str(), posture))
            .collect();
        for device in &row.roster.0.devices {
            let posture = postures.get(device.id.as_str()).copied();
            let digest = posture.and_then(|posture| posture.owner_digest.clone());
            let mut entry = PostureDevice {
                provider,
                source: label.clone(),
                device_id: device.id.clone(),
                name: device.hostname.clone(),
                serial_number: device.serial_number.clone(),
                platform: device.platform,
                os_version: posture.and_then(|posture| posture.os_version.clone()),
                last_seen_at: posture.and_then(|posture| posture.last_seen_at),
                owner: digest
                    .as_ref()
                    .and_then(|digest| people.get(digest).cloned()),
                user_named: digest.is_some(),
                disk_encrypted: posture.and_then(|posture| posture.disk_encrypted),
                screen_lock: posture.and_then(|posture| posture.screen_lock),
                firewall: posture.and_then(|posture| posture.firewall),
                antivirus: posture.and_then(|posture| posture.antivirus),
                outdated: posture.map_or_else(Vec::new, |posture| posture.outdated.clone()),
                needs_setup: posture.map_or_else(Vec::new, |posture| posture.needs_setup.clone()),
                left_out: posture.map_or_else(Vec::new, |posture| posture.left_out.clone()),
                reportable: posture.map_or_else(Vec::new, |posture| posture.reportable.clone()),
                standing: DeviceStanding::NotReported,
                source_complete: row.complete,
            };
            entry.standing = standing(&entry);
            devices.push((entry, digest));
        }
    }
    devices.sort_by(|(a, _), (b, _)| {
        let owner = |device: &PostureDevice| {
            device
                .owner
                .as_ref()
                .map(|owner| (0, owner.display_name.to_lowercase(), owner.id.clone()))
                .unwrap_or((1, String::new(), String::new()))
        };
        let name = |device: &PostureDevice| device.name.clone().unwrap_or_default().to_lowercase();
        (owner(a), name(a), a.provider.as_str(), &a.device_id).cmp(&(
            owner(b),
            name(b),
            b.provider.as_str(),
            &b.device_id,
        ))
    });
    Ok((devices, sources))
}

/// The active people of the directory who have an email, by the digest of that email. When two
/// people share an email, the one added first owns its devices.
pub(crate) async fn people_by_digest(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<BTreeMap<String, DeviceOwner>, AppError> {
    let rows = sqlx::query_as::<_, PersonRow>(
        "SELECT DISTINCT ON (digest) id, display_name, email, digest
         FROM (
             SELECT id, display_name, email,
                    encode(sha256(convert_to(lower(btrim(email)), 'UTF8')), 'hex') AS digest
             FROM policy_directory_people
             WHERE workspace_id = $1 AND active AND btrim(COALESCE(email, '')) <> ''
         ) person
         ORDER BY digest, id",
    )
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows
        .into_iter()
        .map(|row| {
            (
                row.digest,
                DeviceOwner {
                    id: row.id.to_string(),
                    display_name: row.display_name,
                    email: row.email,
                },
            )
        })
        .collect())
}

fn matches_search(device: &PostureDevice, term: &str) -> bool {
    let contains =
        |value: Option<&str>| value.is_some_and(|text| text.to_lowercase().contains(term));
    contains(device.name.as_deref())
        || contains(device.serial_number.as_deref())
        || contains(device.os_version.as_deref())
        || device.owner.as_ref().is_some_and(|owner| {
            contains(Some(&owner.display_name)) || contains(owner.email.as_deref())
        })
}

#[utoipa::path(
    get,
    path = "/api/program/devices",
    operation_id = "listDevicePosture",
    params(DeviceRegisterQuery),
    responses(
        (status = 200, description = "Up to 50 managed devices by person, with the security settings their device manager reports", body = DeviceRegisterPage),
        (status = 400, description = "Invalid filter or page", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "Devices could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<DeviceRegisterQuery>, QueryRejection>,
) -> Result<Json<DeviceRegisterPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let search = match query.q.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(text) => Some(
            validation::single_line_text(text, TITLE_MAX)
                .ok_or_else(errors::invalid)?
                .to_lowercase(),
        ),
    };
    let person = query
        .person
        .as_deref()
        .map(validation::positive_id)
        .transpose()?
        .map(|id| id.to_string());
    let page = match query.page.as_deref() {
        None => 1,
        Some(raw) => validation::positive_id(raw)?,
    };
    if page > 100_000 {
        return Err(errors::invalid());
    }
    let filter = query.standing.unwrap_or_default();

    ensure_workspace_members_present_in_tx(&mut tx, &member.workspace_id).await?;
    let people = people_by_digest(&mut tx, &member.workspace_id).await?;
    let (devices, sources) = read_devices(&mut tx, &member.workspace_id, &people).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let mut summary = DeviceSummary::default();
    for (device, _) in &devices {
        summary.total += 1;
        match device.standing {
            DeviceStanding::Meets => summary.meets += 1,
            DeviceStanding::Attention => summary.attention += 1,
            DeviceStanding::PartlyReported => summary.partly_reported += 1,
            DeviceStanding::NotReported => summary.not_reported += 1,
        }
        if device.owner.is_none() {
            summary.unassigned += 1;
        }
    }
    let matching: Vec<PostureDevice> = devices
        .into_iter()
        .map(|(device, _)| device)
        .filter(|device| match filter {
            DeviceFilter::All => true,
            DeviceFilter::Attention => device.standing == DeviceStanding::Attention,
            DeviceFilter::PartlyReported => device.standing == DeviceStanding::PartlyReported,
            DeviceFilter::NotReported => device.standing == DeviceStanding::NotReported,
            DeviceFilter::Meets => device.standing == DeviceStanding::Meets,
            DeviceFilter::Unassigned => device.owner.is_none(),
        })
        .filter(|device| {
            person
                .as_deref()
                .is_none_or(|id| device.owner.as_ref().is_some_and(|owner| owner.id == id))
        })
        .filter(|device| {
            search
                .as_deref()
                .is_none_or(|term| matches_search(device, term))
        })
        .collect();
    let total = i64::try_from(matching.len()).unwrap_or(i64::MAX);
    let offset = usize::try_from(page - 1)
        .unwrap_or(usize::MAX)
        .saturating_mul(PAGE_SIZE);
    let devices = matching.into_iter().skip(offset).take(PAGE_SIZE).collect();
    Ok(Json(DeviceRegisterPage {
        access: member,
        devices,
        sources,
        summary,
        total,
        page,
        page_size: PAGE_SIZE as i64,
    }))
}

#[utoipa::path(
    get,
    path = "/api/devices/mine",
    operation_id = "listMyDevices",
    responses(
        (status = 200, description = "The managed devices assigned to the signed-in member's work email, and what they stated about their own computer", body = MyDevices),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace member or matching session required", body = ApiError),
        (status = 500, description = "Devices could not be read", body = ApiError)
    )
)]
pub async fn list_mine(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<MyDevices>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    ensure_workspace_members_present_in_tx(&mut tx, &member.workspace_id).await?;
    let own = sqlx::query_as::<_, PersonRow>(
        "SELECT id, display_name, email,
                encode(sha256(convert_to(lower(btrim(email)), 'UTF8')), 'hex') AS digest
         FROM policy_directory_people
         WHERE workspace_id = $1 AND member_id = $2 AND active
           AND btrim(COALESCE(email, '')) <> ''",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let devices = match own {
        None => Vec::new(),
        Some(person) => {
            let digest = person.digest.clone();
            let people = BTreeMap::from([(
                person.digest,
                DeviceOwner {
                    id: person.id.to_string(),
                    display_name: person.display_name,
                    email: person.email,
                },
            )]);
            let (devices, _) = read_devices(&mut tx, &member.workspace_id, &people).await?;
            devices
                .into_iter()
                .filter(|(_, owner)| owner.as_deref() == Some(digest.as_str()))
                .map(|(device, _)| device)
                .collect()
        }
    };
    let own_computer = statements::own_computer(&mut tx, &member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(MyDevices {
        access: member,
        devices,
        own_computer,
    }))
}

#[cfg(test)]
mod tests;
