use std::collections::HashSet;

use super::{Client, Result, Value, send};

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
    let field = collection(kind)?;
    let cursor = match kind {
        "audits" => "nextAfter",
        "checks" => "nextCursor",
        _ => "nextBefore",
    };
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
    // Only check summaries accept a server-side page size. Other registers
    // use the last returned ID as their continuation, even across fixed pages.
    let page_size = limit.filter(|_| kind == "checks");
    let cap = limit.filter(|_| kind != "checks");
    let mut seen = HashSet::new();
    let mut rows = Vec::new();
    let mut counts = Vec::new();
    loop {
        let mut request = client
            .get(format!("{api}/records"))
            .query(&[("kind", kind)])
            .query(&params);
        if let Some(size) = page_size {
            request = request.query(&[("limit", size)]);
        }
        let mut page: Value = send(request, token, "read_records")
            .await?
            .json()
            .await
            .map_err(|_| "response")?;
        rows.append(page[field].as_array_mut().ok_or("response")?);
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
        params.clear();
        if kind == "checks" {
            params.push((
                "checkedAt",
                next["checkedAt"].as_str().ok_or("response")?.to_owned(),
            ));
        }
        let after = if kind == "checks" { &next["id"] } else { next };
        params.push(("after", after.as_str().ok_or("response")?.to_owned()));
        if !seen.insert(next.to_string()) {
            return Err("response");
        }
    }
}
