use std::{collections::HashSet, time::Duration};

use super::{Client, RequestBuilder, Result, Value, check_response, retry_after};

pub fn collection(kind: &str) -> Result<&str> {
    match kind {
        "controls" | "risks" | "policies" | "vendors" | "incidents" | "vulnerabilities"
        | "checks" | "tasks" | "evidence" | "documents" => Ok(kind),
        "evidence-requests" => Ok("requests"),
        "audits" => Ok("engagements"),
        "access-reviews" => Ok("reviews"),
        "corrective-actions" => Ok("nonconformities"),
        _ => Err("usage"),
    }
}

pub async fn list(
    client: &Client,
    api: &str,
    token: &str,
    kind: &str,
    mut options: &[&str],
) -> Result<Value> {
    let mut all = false;
    let mut limit = None;
    let mut params = Vec::new();
    let mut fixed = Vec::new();
    while !options.is_empty() {
        match options {
            ["--control", id, tail @ ..]
                if fixed.is_empty() && matches!(kind, "evidence" | "evidence-requests") =>
            {
                fixed.push(("controlId", id.to_string()));
                options = tail;
            }
            ["--scope", scope, tail @ ..] if fixed.is_empty() && kind == "tasks" => {
                fixed.push(("scope", scope.to_string()));
                options = tail;
            }
            ["--all", tail @ ..] if !all => {
                all = true;
                options = tail;
            }
            ["--limit", n, tail @ ..] if limit.is_none() => {
                limit = Some(n.parse::<usize>().ok().filter(|n| *n > 0).ok_or("usage")?);
                options = tail;
            }
            [
                flag @ ("--page" | "--after" | "--checked-at"),
                value,
                tail @ ..,
            ] => {
                params.push((
                    if *flag == "--checked-at" {
                        "checkedAt"
                    } else {
                        &flag[2..]
                    },
                    value.to_string(),
                ));
                options = tail;
            }
            _ => return Err("usage"),
        }
    }
    if kind == "evidence" && fixed.is_empty() {
        return Err("usage");
    }
    if kind == "tasks" {
        if !params.is_empty() {
            return Err("usage");
        }
        return tasks(client, api, token, &fixed, limit).await;
    }
    pages(client, api, token, kind, &fixed, &mut params, (all, limit))
        .await
        .inspect_err(|_| {
            let mut flags = Vec::new();
            for (name, flag) in [("after", "--after"), ("checkedAt", "--checked-at")] {
                if let Some((_, value)) = params.iter().find(|(key, _)| *key == name) {
                    let safe = value
                        .replace(char::is_control, "")
                        .replace(token, "[REDACTED]");
                    if safe
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.:+".contains(&b))
                    {
                        flags.push(format!("{flag} {safe}"));
                    } else {
                        flags.push(format!("{flag} '{}'", safe.replace('\'', "'\\''")));
                    }
                }
            }
            if !flags.is_empty() {
                eprintln!("{}", flags.join(" "));
            }
        })
}

// Rebuild only this GET. Never repeat a write when the server limits a token.
async fn read_page(request: RequestBuilder, token: &str) -> Result<Value> {
    let mut retries = 2;
    loop {
        let response = request
            .try_clone()
            .ok_or("network")?
            .bearer_auth(token)
            .send()
            .await
            .map_err(|_| "network")?;
        if response.status() == 429
            && retries > 0
            && let Some(seconds) = retry_after(&response).filter(|s| *s <= 60)
        {
            retries -= 1;
            drop(response);
            tokio::time::sleep(Duration::from_secs(seconds)).await;
            continue;
        }
        return check_response(response, token, "read_records")
            .await?
            .json()
            .await
            .map_err(|_| "response");
    }
}

// A group's key in the My work answer, and its name as the `group` parameter.
const GROUPS: [(&str, &str); 6] = [
    ("overdue", "overdue"),
    ("dueToday", "due_today"),
    ("dueSoon", "due_soon"),
    ("upcoming", "upcoming"),
    ("waiting", "waiting"),
    ("noDate", "no_date"),
];

// My work answers open tasks in due date groups. Read every group to its end, so a list is
// one array like any other register.
async fn tasks(
    client: &Client,
    api: &str,
    token: &str,
    fixed: &[(&str, String)],
    limit: Option<usize>,
) -> Result<Value> {
    let request = |extra: &[(&str, &str)]| {
        client
            .get(format!("{api}/records"))
            .query(&[("kind", "tasks")])
            .query(fixed)
            .query(extra)
    };
    let mut first = read_page(request(&[]), token).await?;
    let mut rows = Vec::new();
    for (key, name) in GROUPS {
        let mut group = first["groups"][key].take();
        let mut seen = HashSet::new();
        loop {
            for mut item in group["items"].as_array_mut().ok_or("response")?.drain(..) {
                item["group"] = name.into();
                rows.push(item);
            }
            if limit.is_some_and(|max| rows.len() >= max) {
                break;
            }
            let Some(cursor) = group["nextCursor"].as_str().map(str::to_owned) else {
                break;
            };
            if !seen.insert(cursor.clone()) {
                return Err("response");
            }
            let mut page =
                read_page(request(&[("group", name), ("after", &cursor)]), token).await?;
            group = page["group"].take();
        }
    }
    if let Some(max) = limit {
        rows.truncate(max);
    }
    Ok(serde_json::json!({ "tasks": rows }))
}

async fn pages(
    client: &Client,
    api: &str,
    token: &str,
    kind: &str,
    fixed: &[(&str, String)],
    params: &mut Vec<(&str, String)>,
    (all, limit): (bool, Option<usize>),
) -> Result<Value> {
    let field = collection(kind)?;
    // The workspace's request register pages by number. One control's requests use a cursor.
    let register = kind == "evidence-requests" && fixed.is_empty();
    let mut number = params
        .iter()
        .find(|(key, _)| *key == "page")
        .and_then(|(_, value)| value.parse::<u32>().ok())
        .unwrap_or(1);
    let cursor = match kind {
        "audits" => "nextAfter",
        _ if register => "nextAfter",
        "checks" => "nextCursor",
        _ => "nextBefore",
    };
    let page_size = limit.filter(|_| kind == "checks");
    let cap = limit.filter(|_| kind != "checks");
    let mut seen = HashSet::new();
    let mut rows = Vec::new();
    let mut counts = Vec::new();
    loop {
        let mut request = client
            .get(format!("{api}/records"))
            .query(&[("kind", kind)])
            .query(fixed)
            .query(params.as_slice());
        if let Some(size) = page_size {
            request = request.query(&[("limit", size)]);
        }
        let mut page = read_page(request, token).await?;
        rows.append(
            page.get_mut(field)
                .and_then(Value::as_array_mut)
                .ok_or("response")?,
        );
        if let Some(items) = page
            .get_mut("acknowledgements")
            .and_then(Value::as_array_mut)
        {
            counts.append(items);
        }
        if let Some(max) = cap
            && rows.len() > max
        {
            rows.truncate(max);
            // The register continues by page number, so a cut inside a page has no cursor.
            page[cursor] = if register {
                Value::Null
            } else {
                rows[max - 1]["id"].as_str().ok_or("response")?.into()
            };
            if page.get("hasMore").is_some() {
                page["hasMore"] = true.into();
            }
            let ids: HashSet<_> = rows.iter().filter_map(|r| r["id"].as_str()).collect();
            counts.retain(|c| c["policyId"].as_str().is_some_and(|id| ids.contains(id)));
        }
        if page[cursor].is_null() || cap.map_or(!all, |max| rows.len() >= max) {
            page[field] = Value::Array(rows);
            if page.get("acknowledgements").is_some() {
                page["acknowledgements"] = Value::Array(counts);
            }
            return Ok(page);
        }
        let next = &page[cursor];
        if !seen.insert(next.to_string()) {
            return Err("response");
        }
        if register {
            number += 1;
            *params = vec![("page", number.to_string())];
            continue;
        }
        let after = if kind == "checks" { &next["id"] } else { next };
        let after = after.as_str().ok_or("response")?.to_owned();
        let mut continuation = vec![("after", after)];
        if kind == "checks" {
            continuation.push((
                "checkedAt",
                next["checkedAt"].as_str().ok_or("response")?.to_owned(),
            ));
        }
        *params = continuation;
    }
}
