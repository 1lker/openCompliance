use super::*;
use crate::{
    governance::nonconformities::{self, NonconformityStatus, ReviseNonconformity},
    remediation_tasks::ad_hoc,
};
use serde_json::{Value, json};
use sqlx::Acquire;

#[derive(Clone, Debug, PartialEq, sqlx::FromRow)]
struct Pair {
    owner: String,
    done: bool,
}
impl Link {
    async fn local(&self, db: &mut PgConnection, w: &str) -> Result<Pair> {
        let query = if self.kind == "task" {
            "SELECT owner_member_id AS owner, outcome IS NOT NULL AS done FROM ad_hoc_tasks WHERE workspace_id=$1 AND id=$2"
        } else {
            "SELECT owner_member_id AS owner,status<>'open' AS done FROM nonconformity_revisions WHERE workspace_id=$1 AND nonconformity_id=$2 ORDER BY revision DESC LIMIT 1"
        };
        Ok(sqlx::query_as(query)
            .bind(w)
            .bind(self.id)
            .fetch_one(db)
            .await?)
    }
    async fn baseline(
        &self,
        db: &mut PgConnection,
        w: &str,
        p: &str,
    ) -> Result<Option<(String, bool, bool)>> {
        Ok(sqlx::query_as("SELECT owner_id,completed,conflict FROM task_sync_links WHERE workspace_id=$1 AND provider=$2 AND remote_id=$3 AND record_kind=$4 AND record_id=$5 FOR UPDATE")
        .bind(w).bind(p).bind(&self.remote).bind(&self.kind).bind(self.id).fetch_optional(db).await?)
    }
    async fn save(
        &self,
        db: &mut PgConnection,
        w: &str,
        p: &str,
        pair: &Pair,
        conflict: bool,
    ) -> Result<()> {
        let result=sqlx::query("INSERT INTO task_sync_links(workspace_id,provider,remote_id,record_kind,record_id,owner_id,completed,conflict)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(workspace_id,provider,remote_id)
        DO UPDATE SET owner_id=$6,completed=$7,conflict=$8 WHERE task_sync_links.record_kind=$4 AND task_sync_links.record_id=$5")
        .bind(w).bind(p).bind(&self.remote).bind(&self.kind).bind(self.id).bind(&pair.owner).bind(pair.done).bind(conflict).execute(db).await?;
        if result.rows_affected() != 1 {
            return Err("link changed".into());
        }
        Ok(())
    }
    fn record(&self) -> String {
        format!("{} {}", self.kind, self.id)
    }

    async fn apply(
        &self,
        tx: &mut Tx<'_>,
        actor: &Member,
        local: &Pair,
        target: &Pair,
        key: &str,
    ) -> Result<()> {
        let w = &actor.workspace_id;
        if self.kind == "task" {
            let locked=sqlx::query_as::<_,Pair>("SELECT owner_member_id AS owner,outcome IS NOT NULL AS done FROM ad_hoc_tasks WHERE workspace_id=$1 AND id=$2 FOR UPDATE")
                .bind(w).bind(self.id).fetch_one(&mut **tx).await?;
            if locked != *local {
                return Err("concurrent edit".into());
            }
            if local.done {
                return Err("terminal task".into());
            }
            if target.owner != local.owner {
                if !route_guard::MANAGE_PROGRAM.admits(actor) {
                    return Err("assignment refused".into());
                }
                access::require_admitted_member(tx, w, &target.owner, &route_guard::ASSIGNED_WORK)
                    .await
                    .map_err(|_| "invalid owner")?;
                let changed=sqlx::query("UPDATE ad_hoc_tasks SET owner_member_id=$3,version=version+1,updated_by=$4,updated_at=statement_timestamp()
                WHERE workspace_id=$1 AND id=$2 AND outcome IS NULL AND owner_member_id=$5")
                .bind(w).bind(self.id).bind(&target.owner).bind(&actor.member_id).bind(&local.owner).execute(&mut **tx).await?;
                if changed.rows_affected() != 1 {
                    return Err("concurrent edit".into());
                }
            }
            if target.done {
                if actor.member_id != target.owner || !route_guard::ASSIGNED_WORK.admits(actor) {
                    return Err("completion refused".into());
                }
                ad_hoc::complete_owned(tx, actor, self.id, None)
                    .await
                    .map_err(|_| "completion refused")?;
            }
        } else {
            if !route_guard::ASSIGNED_WORK.admits(actor) {
                return Err("revision refused".into());
            }
            let row=sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('expectedRevision',revision,'workspaceId',workspace_id,
                'memberId',$3::text,'requestId',$4::text,'title',title,'description',description,'correction',correction,
                'rootCause',root_cause,'correctiveAction',corrective_action,'ownerMemberId',owner_member_id,
                'dueOn',due_on,'dueReason',due_reason,'controlId',control_id::text,'status',status)
                FROM nonconformity_revisions WHERE workspace_id=$1 AND nonconformity_id=$2 ORDER BY revision DESC LIMIT 1")
                .bind(w).bind(self.id).bind(&actor.member_id).bind(key).fetch_one(&mut **tx).await?;
            let mut input: ReviseNonconformity = serde_json::from_value(row)?;
            if input.owner_member_id != local.owner
                || (input.status != NonconformityStatus::Open) != local.done
            {
                return Err("concurrent edit".into());
            }
            input.owner_member_id = target.owner.clone();
            input.status = if target.done {
                NonconformityStatus::ActionCompleted
            } else {
                NonconformityStatus::Open
            };
            nonconformities::revise(tx, actor, self.id, input)
                .await
                .map_err(|_| "revision refused")?;
        }
        Ok(())
    }
}

impl Tracker {
    fn external(&self, id: &str) -> Result<&str> {
        self.users
            .iter()
            .find(|(_, v)| v.as_str() == id)
            .map(|(k, _)| k.as_str())
            .ok_or_else(|| "unmapped owner".into())
    }
    async fn remote(&self, p: &str, l: &Link, write: Option<(&Pair, &Pair)>) -> Result<Pair> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()?;
        let mut fields = json!({});
        if let Some((before, after)) = write {
            if before.owner != after.owner {
                fields[if p == "linear" {
                    "assigneeId"
                } else {
                    "assignee"
                }] = json!(self.external(&after.owner)?);
            }
            if before.done != after.done {
                if p == "linear" {
                    fields["stateId"] = json!(if after.done { &self.done } else { &self.open });
                } else {
                    fields["completed"] = json!(after.done);
                }
            }
        }
        let request = if p == "linear" {
            let query = if write.is_some() {
                json!({"query":"mutation Sync($id:String!,$input:IssueUpdateInput!){issueUpdate(id:$id,input:$input){success issue{id state{id} assignee{id}}}}",
                "variables":{"id":l.remote,"input":fields}})
            } else {
                json!({"query":"query Sync($id:String!){issue(id:$id){id state{id} assignee{id}}}","variables":{"id":l.remote}})
            };
            client
                .post("https://api.linear.app/graphql")
                .header("Authorization", &self.token)
                .json(&query)
        } else {
            let url = format!(
                "https://app.asana.com/api/1.0/tasks/{}?opt_fields=completed,assignee.gid",
                l.remote
            );
            if write.is_some() {
                client.put(url).json(&json!({"data":fields}))
            } else {
                client.get(url)
            }
            .bearer_auth(&self.token)
        };
        let mut response = request.send().await?.error_for_status()?;
        let mut body = Vec::new();
        while let Some(bytes) = response.chunk().await? {
            if body.len() + bytes.len() > 65536 {
                return Err("oversized provider response".into());
            }
            body.extend_from_slice(&bytes);
        }
        let value: Value = serde_json::from_slice(&body)?;
        if !value["errors"].is_null() {
            return Err("provider refused".into());
        }
        let data = &value["data"];
        if p == "linear" && write.is_some() && data["issueUpdate"]["success"] != true {
            return Err("update refused".into());
        }
        let (user, done) = if p == "linear" {
            let issue = if write.is_some() {
                &data["issueUpdate"]["issue"]
            } else {
                &data["issue"]
            };
            let state = issue["state"]["id"].as_str().ok_or("missing state")?;
            if issue["id"] != l.remote
                || (Some(state) != self.open.as_deref() && Some(state) != self.done.as_deref())
            {
                return Err("unknown state".into());
            }
            (
                issue["assignee"]["id"].as_str(),
                Some(state) == self.done.as_deref(),
            )
        } else {
            if data["gid"] != l.remote {
                return Err("wrong task".into());
            }
            (
                data["assignee"]["gid"].as_str(),
                data["completed"].as_bool().ok_or("missing status")?,
            )
        };
        Ok(Pair {
            owner: self
                .users
                .get(user.ok_or("missing assignee")?)
                .ok_or("unknown assignee")?
                .clone(),
            done,
        })
    }
}

pub(super) async fn publish(state: &AppState, c: &Config) {
    for (p, t) in [("linear", &c.linear), ("asana", &c.asana)] {
        let Some(t) = t else {
            continue;
        };
        for link in &t.links {
            if reconcile(state, &c.workspace, p, t, link, None)
                .await
                .is_err()
            {
                tracing::warn!(provider = p, record = link.id, "Task sync unavailable");
            }
        }
    }
}

struct Change<'a> {
    user: &'a str,
    key: String,
    owner: Option<&'a str>,
    done: Option<bool>,
    unsupported: bool,
}

async fn reconcile(
    state: &AppState,
    w: &str,
    p: &str,
    t: &Tracker,
    l: &Link,
    event: Option<Change<'_>>,
) -> Result<()> {
    // Do not hold a connection or the policy and membership locks over HTTP.
    let mut read = state.pool.begin().await?;
    access::require_current_sign_in(&mut read, &state.access)
        .await
        .map_err(|_| "policy changed")?;
    let saved = l.baseline(&mut read, w, p).await?;
    let local = l.local(&mut read, w).await?;
    read.commit().await?;
    let base = saved.as_ref().map(|(owner, done, _)| Pair {
        owner: owner.clone(),
        done: *done,
    });
    let blocked = saved.as_ref().is_some_and(|(_, _, b)| *b);
    if event.is_none() && !blocked && base.as_ref() == Some(&local) {
        return Ok(());
    }
    let mut remote = t.remote(p, l, None).await;
    if let Err(err) = &remote
        && err.is::<reqwest::Error>()
    {
        return Err("provider unavailable".into());
    }
    if event.is_none()
        && !blocked
        && let Some(before) = &base
        && remote.as_ref().ok() == Some(before)
        && t.external(&local.owner).is_ok()
    {
        remote = Ok(t.remote(p, l, Some((before, &local))).await?);
    }

    let mut tx = state.pool.begin().await?;
    access::require_current_sign_in(&mut tx, &state.access)
        .await
        .map_err(|_| "policy changed")?;
    if let Some(e) = &event
        && !claim(&mut tx, w, &e.key).await?
    {
        return Ok(());
    }
    // Another delivery or local edit won the race. Retry with a fresh snapshot.
    if saved != l.baseline(&mut tx, w, p).await? || local != l.local(&mut tx, w).await? {
        return Err("concurrent edit".into());
    }
    let mut actor = "system";
    if remote.as_ref().ok() == Some(&local) {
        l.save(&mut tx, w, p, &local, false).await?;
    } else {
        let mut applied = false;
        if let (Some(e), Ok(target)) = (&event, &remote)
            && let Some(id) = t.users.get(e.user)
        {
            actor = id;
            // Only accept the exact delta signed for this actor, never another field
            // which happened to change between delivery and the provider read.
            if !blocked
                && base.as_ref() == Some(&local)
                && !e.unsupported
                && e.owner
                    .map(|u| t.users.get(u) == Some(&target.owner))
                    .unwrap_or(local.owner == target.owner)
                && e.done.unwrap_or(local.done) == target.done
                && let Ok(m) = member(&mut tx, w, id).await
            {
                let mut write = tx.begin().await?;
                if l.apply(&mut write, &m, &local, target, &e.key)
                    .await
                    .is_ok()
                {
                    activity(&mut write, w, id, &format!("{p}_sync"), &l.record()).await?;
                    l.save(&mut write, w, p, target, false).await?;
                    write.commit().await?;
                    applied = true;
                } else {
                    write.rollback().await?;
                }
            }
        }
        if !applied && (!blocked || event.is_some()) {
            l.save(&mut tx, w, p, base.as_ref().unwrap_or(&local), true)
                .await?;
            activity(&mut tx, w, actor, &format!("{p}_conflict"), &l.record()).await?;
        }
    }
    tx.commit().await?;
    Ok(())
}

pub(super) async fn receive(
    state: &AppState,
    w: &str,
    p: &str,
    t: &Tracker,
    payload: Value,
) -> Result<()> {
    let events = if p == "linear" {
        std::slice::from_ref(&payload)
    } else {
        payload["events"]
            .as_array()
            .ok_or("invalid events")?
            .as_slice()
    };
    for e in events {
        let mut identity = e.clone();
        if p == "linear"
            && let Some(data) = identity.as_object_mut()
        {
            data.remove("webhookTimestamp");
        }
        let key = open_compliance_core::canonical_json::hex_lower(Sha256::digest(format!(
            "{p}{identity}"
        )));
        let (id, change) = if p == "linear" {
            if e["action"] != "update"
                || e["type"] != "Issue"
                || !e["webhookTimestamp"]
                    .as_i64()
                    .is_some_and(|ts| recent(ts / 1000))
            {
                continue;
            }
            let from = &e["updatedFrom"];
            let data = &e["data"];
            let status = from.get("stateId").is_some();
            let assigned = from.get("assigneeId").is_some();
            if !status && !assigned {
                continue;
            }
            let s = data["stateId"]
                .as_str()
                .or_else(|| data["state"]["id"].as_str());
            let owner = data["assigneeId"]
                .as_str()
                .or_else(|| data["assignee"]["id"].as_str());
            (
                data["id"].as_str(),
                Change {
                    key,
                    user: e["actor"]["id"].as_str().unwrap_or_default(),
                    owner: if assigned { owner } else { None },
                    done: status.then_some(s == t.done.as_deref()),
                    unsupported: (assigned && owner.is_none())
                        || (status && s != t.done.as_deref() && s != t.open.as_deref()),
                },
            )
        } else {
            if !e["created_at"]
                .as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .is_some_and(|v| recent(v.timestamp()))
            {
                continue;
            }
            // Asana only supplies new_value for resource fields. The signed
            // system story supplies the direction of a boolean transition.
            let resource = &e["resource"];
            let (task, owner, done) =
                match (resource["resource_type"].as_str(), e["action"].as_str()) {
                    (Some("story"), Some("added")) if e["parent"]["resource_type"] == "task" => {
                        let done = match resource["resource_subtype"].as_str() {
                            Some("marked_complete") => true,
                            Some("marked_incomplete") => false,
                            _ => continue,
                        };
                        (e["parent"]["gid"].as_str(), None, Some(done))
                    }
                    (Some("task"), Some("changed")) => {
                        let value = &e["change"]["new_value"];
                        let (owner, done) = match e["change"]["field"].as_str() {
                            Some("assignee") => {
                                (value["gid"].as_str().or_else(|| value.as_str()), None)
                            }
                            Some("completed") if value.is_boolean() => (None, value.as_bool()),
                            _ => continue,
                        };
                        (resource["gid"].as_str(), owner, done)
                    }
                    _ => continue,
                };
            (
                task,
                Change {
                    key,
                    user: e["user"]["gid"].as_str().unwrap_or_default(),
                    owner,
                    done,
                    unsupported: owner.is_none() && done.is_none(),
                },
            )
        };
        if let Some(l) = t.links.iter().find(|l| Some(l.remote.as_str()) == id) {
            reconcile(state, w, p, t, l, Some(change)).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
