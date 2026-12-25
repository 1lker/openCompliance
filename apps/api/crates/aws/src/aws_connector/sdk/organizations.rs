//! The accounts of an AWS organization, read with `organizations:ListAccounts`.
//!
//! <https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListAccounts.html>

use serde_json::{Map, Value, json};

use super::{
    Session,
    identity_center::{NOT_IN_USE, post_organizations},
    sigv4::AwsHttpError,
};
use crate::{
    aws_connector::{accounts::NAME_MAX, source::CallError},
    validation,
};
use open_compliance_connectors::http_support::MAX_PAGES;

const LIST_ACCOUNTS_TARGET: &str = "AWSOrganizationsV20161128.ListAccounts";
/// The largest page `ListAccounts` returns.
const LIST_ACCOUNTS_PAGE: u32 = 20;
/// The state of an account whose roles can be assumed. AWS named it `Status` before `State`.
const ACTIVE: &str = "ACTIVE";

/// One account of the organization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ListedAccount {
    pub(crate) id: String,
    /// The name the organization gave the account, or its ID when that name cannot be shown.
    pub(crate) name: String,
    pub(crate) active: bool,
}

/// Why the accounts of the organization could not be listed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ListError {
    /// The account belongs to no organization.
    NotInUse,
    /// The role lacks the permission, or its account is neither the management account nor a
    /// delegated administrator: AWS answers both the same way.
    Denied,
    Unavailable,
}

impl From<AwsHttpError> for ListError {
    fn from(error: AwsHttpError) -> Self {
        if error.code.as_deref() == Some(NOT_IN_USE) {
            return Self::NotInUse;
        }
        match error.classify() {
            CallError::Denied => Self::Denied,
            _ => Self::Unavailable,
        }
    }
}

impl Session {
    /// Every account of the organization, or an error: a listing cut short is never returned as
    /// if it were whole.
    pub(crate) async fn organization_accounts(&self) -> Result<Vec<ListedAccount>, ListError> {
        let mut accounts = Vec::new();
        let mut next: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut payload = Map::new();
            payload.insert("MaxResults".into(), json!(LIST_ACCOUNTS_PAGE));
            if let Some(token) = next.take() {
                payload.insert("NextToken".into(), json!(token));
            }
            let body =
                post_organizations(self, LIST_ACCOUNTS_TARGET, &Value::Object(payload)).await?;
            let (page, token) = parse_page(&body)?;
            accounts.extend(page);
            // An empty page can still name a next one, so only the missing token ends the list.
            let Some(token) = token else {
                accounts.sort_by(|a, b| {
                    (a.name.to_lowercase(), &a.id).cmp(&(b.name.to_lowercase(), &b.id))
                });
                accounts.dedup_by(|a, b| a.id == b.id);
                return Ok(accounts);
            };
            next = Some(token);
        }
        Err(ListError::Unavailable)
    }
}

fn parse_page(body: &Value) -> Result<(Vec<ListedAccount>, Option<String>), ListError> {
    let accounts = body["Accounts"]
        .as_array()
        .ok_or(ListError::Unavailable)?
        .iter()
        .map(|account| {
            let id = account["Id"]
                .as_str()
                .filter(|id| crate::aws_connector::account_id_shape(id))
                .ok_or(ListError::Unavailable)?;
            let state = account["State"].as_str().or(account["Status"].as_str());
            Ok(ListedAccount {
                id: id.to_owned(),
                name: account["Name"]
                    .as_str()
                    .and_then(|name| validation::person_name(name, NAME_MAX))
                    .unwrap_or_else(|| id.to_owned()),
                active: state == Some(ACTIVE),
            })
        })
        .collect::<Result<_, ListError>>()?;
    let next = body["NextToken"]
        .as_str()
        .filter(|token| !token.is_empty())
        .map(str::to_owned);
    Ok((accounts, next))
}

/// Run from `identity_center`'s test of the same service's other answers.
#[cfg(test)]
pub(super) fn check_accounts_page() {
    let page = parse_page(&json!({
        "Accounts": [
            {"Id": "111122223333", "Name": "Production", "State": "ACTIVE", "Status": "SUSPENDED"},
            {"Id": "444455556666", "Name": "Old\u{202e}", "Status": "SUSPENDED"},
        ],
        "NextToken": "next",
    }))
    .unwrap();
    let listed = |id: &str, name: &str, active| ListedAccount {
        id: id.into(),
        name: name.into(),
        active,
    };
    assert_eq!(
        page,
        (
            vec![
                listed("111122223333", "Production", true),
                listed("444455556666", "444455556666", false),
            ],
            Some("next".into())
        )
    );
    // A page this connector cannot read never passes for an organization without accounts.
    for unreadable in [json!({}), json!({"Accounts": [{"Id": "1", "Name": "a"}]})] {
        assert_eq!(parse_page(&unreadable), Err(ListError::Unavailable));
    }
}
