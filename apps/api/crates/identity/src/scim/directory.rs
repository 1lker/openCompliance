use super::*;
use crate::{
    access::{Member, Role},
    capabilities::Preset,
    members::{
        email_changed::EmailChanged,
        store,
        types::{NewMember, SignInSetup},
    },
    password_sign_in, validation,
};
use open_compliance_core::limits::{EMAIL_MAX, TITLE_MAX as NAME_MAX};
use std::collections::BTreeSet;

/// Longest identifier a directory gives a user or group, in characters.
const EXTERNAL_ID_MAX: usize = 256;

fn text(value: &Value, max: usize) -> Result<String, Failure> {
    validation::single_line_text(value.as_str().ok_or_else(invalid_value)?, max)
        .ok_or_else(invalid_value)
}
fn ids(value: &Value) -> Result<BTreeSet<i64>, Failure> {
    value
        .as_array()
        .ok_or_else(invalid_value)?
        .iter()
        .map(|v| {
            v["value"]
                .as_str()
                .and_then(validation::parse_positive_id)
                .ok_or_else(invalid_value)
        })
        .collect()
}

fn patch(kind: Kind, mut data: Value, body: Value) -> Result<Value, Failure> {
    let operations = body
        .get("Operations")
        .or_else(|| body.get("operations"))
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or_else(invalid_value)?;
    for op in operations {
        let method = text(&op["op"], 16)?.to_ascii_lowercase();
        let remove = method == "remove";
        if !remove && method != "add" && method != "replace" {
            return Err(invalid_value());
        }
        let path = op.get("path").map(|v| text(v, 256)).transpose()?;
        let changes = if let Some(path) = path {
            json!({(path):op["value"]})
        } else {
            op["value"].clone()
        };
        for (key, val) in changes.as_object().ok_or_else(invalid_value)? {
            let key = key
                .strip_prefix(&format!("{}:", kind.schema()))
                .unwrap_or(key);
            let lower = key.to_ascii_lowercase();
            if kind == Kind::Groups && (lower == "members" || lower.starts_with("members[")) {
                let mut members = ids(&data["members"])?;
                if let Some(filter) = lower.strip_prefix("members[") {
                    let raw = filter
                        .strip_suffix(']')
                        .and_then(|s| s.trim().strip_prefix("value eq "))
                        .ok_or_else(invalid_value)?;
                    let id: String = serde_json::from_str(raw).map_err(|_| invalid_value())?;
                    if !remove {
                        return Err(invalid_value());
                    }
                    members.remove(&validation::parse_positive_id(&id).ok_or_else(invalid_value)?);
                } else if remove && val.is_null() {
                    members.clear();
                } else {
                    let incoming = ids(val)?;
                    match method.as_str() {
                        "add" => members.extend(incoming),
                        "remove" => members.retain(|id| !incoming.contains(id)),
                        _ => members = incoming,
                    }
                }
                data["members"] = Value::Array(
                    members
                        .into_iter()
                        .map(|id| json!({"value":id.to_string()}))
                        .collect(),
                );
                continue;
            }
            // Formatted names feed displayName.
            if kind == Kind::Groups && lower == "id" {
                // Okta names the group it renames beside the new name. An ID never changes.
                if *val != data["id"] {
                    return Err(invalid_value());
                }
                continue;
            }
            if kind == Kind::Users {
                match lower.as_str() {
                    "name" if val.is_object() => {
                        if let Some(formatted) = val.get("formatted") {
                            data["displayName"] = formatted.clone();
                        }
                        continue;
                    }
                    _ => {}
                }
            }
            let field = match lower.as_str() {
                "externalid" => "externalId",
                "displayname" => "displayName",
                "username" if kind == Kind::Users => "userName",
                "active" if kind == Kind::Users => "active",
                "emails" if kind == Kind::Users => "emails",
                "name.formatted" if kind == Kind::Users => "displayName",
                "emails[type eq \"work\"].value" | "emails[primary eq true].value"
                    if kind == Kind::Users && !remove =>
                {
                    data["emails"] = json!([{"value":val}]);
                    continue;
                }
                // Profile fields the workspace does not keep must not hold up the ones it does.
                _ if kind == Kind::Users => continue,
                _ => return Err(Failure(errors::invalid(), "invalidPath")),
            };
            if remove {
                if field != "externalId" && field != "displayName" {
                    return Err(invalid_value());
                }
                data.as_object_mut()
                    .ok_or_else(invalid_value)?
                    .remove(field);
            } else {
                if val.is_null() {
                    return Err(invalid_value());
                }
                data[field] = val.clone();
            }
        }
    }
    Ok(data)
}

/// The address a user's values name: the primary email, the first one, or an email as the username.
fn contact_email(data: &Value, user_name: &str) -> Result<String, Failure> {
    let emails = &data["emails"];
    let email = if emails.is_null() {
        user_name.to_owned()
    } else {
        let list = emails.as_array().ok_or_else(invalid_value)?;
        let item = list
            .iter()
            .find(|x| x["primary"] == true)
            .or_else(|| list.first())
            .ok_or_else(invalid_value)?;
        text(&item["value"], EMAIL_MAX)?
    };
    validation::valid_email(&email).ok_or_else(invalid_value)
}

/// The name a user's values give: the display name, the full name, or the username.
fn person_name(data: &Value, user_name: &str) -> Result<String, Failure> {
    if let Some(name) = data
        .get("displayName")
        .or_else(|| data.pointer("/name/formatted"))
    {
        return text(name, NAME_MAX);
    }
    let full = format!(
        "{} {}",
        data["name"]["givenName"].as_str().unwrap_or(""),
        data["name"]["familyName"].as_str().unwrap_or("")
    );
    validation::single_line_text(
        if full.trim().is_empty() {
            user_name
        } else {
            &full
        },
        NAME_MAX,
    )
    .ok_or_else(invalid_value)
}

/// Whether a value of `active` says the account is off.
fn off(value: &Value) -> bool {
    value == false
        || value
            .as_str()
            .is_some_and(|text| text.eq_ignore_ascii_case("false"))
}

/// Whether a patch ends the account, whatever else it carries.
fn switches_off(body: &Value) -> bool {
    let active = |name: &str| {
        name.strip_prefix(&format!("{}:", Kind::Users.schema()))
            .unwrap_or(name)
            .eq_ignore_ascii_case("active")
    };
    body.get("Operations")
        .or_else(|| body.get("operations"))
        .and_then(Value::as_array)
        .is_some_and(|operations| {
            operations
                .iter()
                .filter(|op| {
                    op["op"].as_str().is_some_and(|op| {
                        op.eq_ignore_ascii_case("replace") || op.eq_ignore_ascii_case("add")
                    })
                })
                .filter_map(|op| match op["path"].as_str() {
                    Some(path) => active(path).then(|| off(&op["value"])),
                    None => op["value"]
                        .as_object()?
                        .iter()
                        .rfind(|(name, _)| active(name))
                        .map(|(_, value)| off(value)),
                })
                .next_back()
                .unwrap_or(false)
        })
}

/// Whether every value of a user that the workspace keeps can be stored, and no other user of the
/// directory has its username or external ID.
async fn storable(
    db: &mut PgConnection,
    workspace: &str,
    id: Option<i64>,
    data: &Value,
) -> Result<bool, Failure> {
    let Ok(user_name) = text(&data["userName"], EMAIL_MAX) else {
        return Ok(false);
    };
    let Ok(external) = data
        .get("externalId")
        .map(|id| text(id, EXTERNAL_ID_MAX))
        .transpose()
    else {
        return Ok(false);
    };
    if contact_email(data, &user_name).is_err() || person_name(data, &user_name).is_err() {
        return Ok(false);
    }
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM scim_users
            WHERE workspace_id = $1 AND id IS DISTINCT FROM $2
              AND (lower(user_name) = lower($3) OR external_id = $4)
         )",
    )
    .bind(workspace)
    .bind(id)
    .bind(&user_name)
    .bind(&external)
    .fetch_one(db)
    .await?;
    Ok(!taken)
}

/// Writes one user or group. `local_sign_in` is as in [`store::change_email`]. An administrator whose
/// address it replaced is told, like after a change by hand, with the emails it returns: send them
/// once the change is committed.
pub(super) async fn write(
    db: &mut PgConnection,
    token: &ApiToken,
    local_sign_in: bool,
    kind: Kind,
    id: Option<i64>,
    action: Action,
) -> Result<(i64, &'static str, Option<EmailChanged>), Failure> {
    let w = &token.workspace_id;
    let old = if id.is_some() {
        read(
            db,
            w,
            kind,
            id,
            Page {
                filter: None,
                start_index: None,
                count: None,
            },
        )
        .await?
    } else {
        Value::Null
    };
    let deleting = matches!(action, Action::Delete);
    let mut ends = false;
    let data = match action {
        Action::Create(v) => Ok(v),
        Action::Replace(v) => {
            ends = kind == Kind::Users && v.get("active").is_some_and(off);
            Ok(v)
        }
        Action::Patch(v) => {
            // Only a patch that names it says whether the account is active.
            let mut unchanged = old.clone();
            if let Some(user) = unchanged.as_object_mut() {
                user.remove("active");
            }
            ends = kind == Kind::Users && switches_off(&v);
            patch(kind, unchanged, v)
        }
        Action::Delete => Ok(old.clone()),
        _ => return Err(invalid_value()),
    };
    // Ending an account never waits for the other values to be right.
    let keeps_old_values = ends
        && match &data {
            Ok(data) => !storable(db, w, id, data).await?,
            Err(_) => true,
        };
    let data = if keeps_old_values {
        let mut ended = old.clone();
        ended["active"] = Value::Bool(false);
        ended
    } else {
        data?
    };
    let source = Source::from(token);
    let external = data
        .get("externalId")
        .map(|v| text(v, EXTERNAL_ID_MAX))
        .transpose()?;
    let key = text(
        &data[kind.key()],
        if kind == Kind::Users {
            EMAIL_MAX
        } else {
            NAME_MAX
        },
    )?;
    let mut verb = if id.is_none() {
        "created"
    } else if deleting {
        "deleted"
    } else {
        "updated"
    };
    if kind == Kind::Groups {
        let id = group(db, token, id, &key, external, data.get("members"), deleting).await?;
        source
            .event(db, id, None, Some(id), &format!("Group {verb}"), None)
            .await?;
        return Ok((id, verb, None));
    }
    let actor = &token.actor_id;
    let active = match data.get("active") {
        None => old["active"].as_bool().unwrap_or(true),
        Some(Value::Bool(v)) => *v,
        Some(Value::String(s)) if s.eq_ignore_ascii_case("false") => false,
        Some(Value::String(s)) if s.eq_ignore_ascii_case("true") => true,
        _ => return Err(invalid_value()),
    } && !deleting;
    let previous = old["active"].as_bool().unwrap_or(false);
    let ends_account = deleting || data.get("active").is_some() && !active;
    let name = person_name(&data, &key)?;
    let email = contact_email(&data, &key)?;
    let member = if let Some(id) = id {
        sqlx::query_scalar::<_, String>(
            "SELECT member_id FROM scim_users WHERE workspace_id=$1 AND id=$2",
        )
        .bind(w)
        .bind(id)
        .fetch_one(&mut *db)
        .await?
    } else {
        store::allocate_member_id(db, w, Some(&email), &name).await?
    };
    if member == *actor {
        return Err(Failure(
            errors::forbidden(ErrorCode::RoleNotAllowed),
            "Cannot change token owner",
        ));
    }
    if active {
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM workspace_members
                JOIN workspace_member_profiles USING (workspace_id, member_id)
                WHERE workspace_id = $1 AND member_id <> $2
                  AND lower(contact_email) = lower($3)
             )",
        )
        .bind(w)
        .bind(&member)
        .bind(&email)
        .fetch_one(&mut *db)
        .await?;
        if taken {
            return Err(Failure(errors::conflict(ErrorCode::Conflict), "uniqueness"));
        }
    }
    let mut told = None;
    if !previous && (active || id.is_none()) {
        let input = NewMember {
            workspace_id: w.clone(),
            member_id: member.clone(),
            contact_email: Some(email.clone()),
            display_name: name.clone(),
            role: Role::Participant,
            presets: vec![],
        };
        store::add(db, &input, actor, SignInSetup::Provisioned).await?;
        if let Some(id) = id {
            sqlx::query(
                "UPDATE scim_users SET applied_presets='{}' WHERE workspace_id=$1 AND id=$2",
            )
            .bind(w)
            .bind(id)
            .execute(&mut *db)
            .await?;
            apply_roles(db, &source, id, None).await?;
            verb = "reactivated";
        }
    } else if !deleting {
        let before = old["emails"][0]["value"]
            .as_str()
            .unwrap_or_default()
            .trim();
        let replaced = before.to_lowercase() != email.to_lowercase();
        // The rule of `store::change_email`: a member who signs in with a password has the address alone.
        if active
            && replaced
            && store::has_password(db, w, &member).await?
            && password_sign_in::is_sign_in_email_shared(db, &email, w, &member).await?
        {
            return Err(Failure(errors::conflict(ErrorCode::Conflict), "uniqueness"));
        }
        if !before.is_empty() && replaced {
            store::end_what_address_opened(db, w, &member, local_sign_in).await?;
            sqlx::query("DELETE FROM sessions WHERE workspace_id = $1 AND member_id = $2")
                .bind(w)
                .bind(&member)
                .execute(&mut *db)
                .await?;
        }
        sqlx::query("UPDATE workspace_member_profiles SET display_name=$3,contact_email=$4 WHERE workspace_id=$1 AND member_id=$2")
            .bind(w).bind(&member).bind(&name).bind(&email).execute(&mut *db).await?;
        // The directory gives nobody administrator access, but whoever has the new address signs in with it.
        if active && !before.is_empty() && replaced && administers(db, w, &member).await? {
            told = Some(EmailChanged::read(db, w, &member, before.to_owned()).await?);
        }
    }
    if active {
        sqlx::query("INSERT INTO policy_directory_people(workspace_id,member_id,display_name,email) VALUES ($1,$2,$3,$4)
        ON CONFLICT (workspace_id,member_id) WHERE member_id IS NOT NULL DO UPDATE SET display_name=$3,email=$4,updated_at=statement_timestamp()")
        .bind(w).bind(&member).bind(&name).bind(&email).execute(&mut *db).await?;
    } else if previous || id.is_none() {
        // The profile trigger opens a departure and closes outstanding policy grants.
        store::deactivate(db, w, &member, actor).await?;
        if !deleting {
            verb = "deactivated";
        }
    } else if ends_account {
        reopening::directory_ended(db, w, &member).await?;
    }
    let id = if deleting {
        sqlx::query_scalar(
            "DELETE FROM scim_users WHERE workspace_id=$1 AND member_id=$2 RETURNING id",
        )
        .bind(w)
        .bind(&member)
        .fetch_one(&mut *db)
        .await?
    } else {
        sqlx::query_scalar("INSERT INTO scim_users(workspace_id,member_id,user_name,external_id) VALUES ($1,$2,$3,$4)
            ON CONFLICT (workspace_id,member_id) DO UPDATE SET user_name=$3,external_id=$4 RETURNING id")
            .bind(w).bind(&member).bind(key).bind(external).fetch_one(&mut *db).await?
    };
    if !deleting
        && old["emails"][0]["value"]
            .as_str()
            .is_some_and(|before| before != email)
    {
        api_tokens::event(db, token, "scim_contact_changed").await?;
        source
            .event(db, id, Some(&member), None, "Contact email changed", None)
            .await?;
    }
    source
        .event(db, id, Some(&member), None, &format!("User {verb}"), None)
        .await?;
    Ok((id, verb, told))
}

async fn administers(
    db: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<bool, sqlx::Error> {
    let member: Option<Member> = sqlx::query_as(
        "SELECT * FROM effective_workspace_members WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .fetch_optional(db)
    .await?;
    Ok(member.is_some_and(|member| member.has_workspace_administration()))
}

async fn group(
    db: &mut PgConnection,
    token: &ApiToken,
    id: Option<i64>,
    name: &str,
    external: Option<String>,
    members: Option<&Value>,
    deleting: bool,
) -> Result<i64, Failure> {
    let w = &token.workspace_id;
    let id = if let Some(id) = id {
        sqlx::query(
            "UPDATE scim_groups SET display_name=$3,external_id=$4 WHERE workspace_id=$1 AND id=$2",
        )
        .bind(w)
        .bind(id)
        .bind(name)
        .bind(external)
        .execute(&mut *db)
        .await?;
        id
    } else {
        sqlx::query_scalar("INSERT INTO scim_groups(workspace_id,display_name,external_id) VALUES ($1,$2,$3) RETURNING id")
            .bind(w).bind(name).bind(external).fetch_one(&mut *db).await?
    };
    let source = Source::from(token);
    let mapped: Option<Preset> =
        sqlx::query_scalar("SELECT preset FROM scim_groups WHERE workspace_id=$1 AND id=$2")
            .bind(w)
            .bind(id)
            .fetch_one(&mut *db)
            .await?;
    let previous: BTreeSet<i64> = sqlx::query_scalar(
        "SELECT user_id FROM scim_memberships WHERE workspace_id=$1 AND group_id=$2",
    )
    .bind(w)
    .bind(id)
    .fetch_all(&mut *db)
    .await?
    .into_iter()
    .collect();
    let desired = if deleting {
        BTreeSet::new()
    } else {
        members.map(ids).transpose()?.unwrap_or_default()
    };
    let removed: Vec<_> = previous.difference(&desired).copied().collect();
    let added: Vec<_> = desired.difference(&previous).copied().collect();
    if !added.is_empty() {
        let inserted = sqlx::query(
            "INSERT INTO scim_memberships(workspace_id,group_id,user_id)
            SELECT workspace_id,$2,id FROM scim_users WHERE workspace_id=$1 AND id=ANY($3)",
        )
        .bind(w)
        .bind(id)
        .bind(&added)
        .execute(&mut *db)
        .await?;
        if inserted.rows_affected() != added.len() as u64 {
            return Err(invalid_value());
        }
    }
    if deleting {
        if mapped.is_some() {
            source.mapping(db, id, mapped, None).await?;
        }
        sqlx::query("DELETE FROM scim_groups WHERE workspace_id=$1 AND id=$2")
            .bind(w)
            .bind(id)
            .execute(&mut *db)
            .await?;
    } else if !removed.is_empty() {
        sqlx::query("DELETE FROM scim_memberships WHERE workspace_id=$1 AND group_id=$2 AND user_id=ANY($3)")
            .bind(w).bind(id).bind(&removed).execute(&mut *db).await?;
    }
    if mapped.is_some() {
        for user in added.into_iter().chain(removed) {
            apply_roles(db, &source, user, Some(id)).await?;
        }
    }
    Ok(id)
}

/// Only replace a grant still owned by provisioning. A local role, custom assignment,
/// or change to the last applied presets takes precedence over later syncs.
pub(super) async fn apply_roles(
    db: &mut PgConnection,
    source: &Source<'_>,
    user: i64,
    group: Option<i64>,
) -> Result<(), MemberError> {
    let w = source.workspace;
    let Some((member,previous))=sqlx::query_as::<_,(String,Vec<Preset>)>(
        "SELECT u.member_id,u.applied_presets FROM scim_users u
         JOIN workspace_members m USING(workspace_id,member_id)
         WHERE u.workspace_id=$1 AND u.id=$2 AND m.custom_role_id IS NULL
           AND ((m.role='participant' AND cardinality(u.applied_presets)=0)
             OR (m.role='operator' AND cardinality(u.applied_presets)>0 AND m.presets=u.applied_presets))
         FOR UPDATE OF m")
        .bind(w).bind(user).fetch_optional(&mut *db).await? else{return Ok(());};
    let mut presets: Vec<Preset> = sqlx::query_scalar(
        "SELECT DISTINCT g.preset FROM scim_memberships m JOIN scim_groups g
         ON (g.workspace_id,g.id)=(m.workspace_id,m.group_id)
         WHERE m.workspace_id=$1 AND m.user_id=$2 AND g.preset IS NOT NULL",
    )
    .bind(w)
    .bind(user)
    .fetch_all(&mut *db)
    .await?;
    presets.sort();
    if presets == previous {
        return Ok(());
    }
    let role = if presets.is_empty() {
        Role::Participant
    } else {
        Role::Operator
    };
    store::change_role(db, w, &member, role, &presets, source.actor).await?;
    sqlx::query("UPDATE scim_users SET applied_presets=$3 WHERE workspace_id=$1 AND id=$2")
        .bind(w)
        .bind(user)
        .bind(&presets)
        .execute(&mut *db)
        .await?;
    source
        .event(
            db,
            user,
            Some(&member),
            group,
            "Member access changed",
            Some((&previous, &presets)),
        )
        .await?;
    Ok(())
}
