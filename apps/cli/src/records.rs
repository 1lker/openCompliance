use std::{collections::HashSet, time::Duration};

use super::{Client, RequestBuilder, Result, Value, check_response, retry_after};

pub fn collection(kind: &str) -> Result<&str> {
    match kind {
        "controls" | "risks" | "policies" | "vendors" | "incidents" | "vulnerabilities"
        | "checks" => Ok(kind),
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
    while !options.is_empty() {
        match options {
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
    pages(client, api, token, kind, &mut params, all, limit)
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

async fn pages(
    client: &Client,
    api: &str,
    token: &str,
    kind: &str,
    params: &mut Vec<(&str, String)>,
    all: bool,
    limit: Option<usize>,
) -> Result<Value> {
    let field = collection(kind)?;
    let cursor = match kind {
        "audits" => "nextAfter",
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
            page[cursor] = rows[max - 1]["id"].as_str().ok_or("response")?.into();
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
