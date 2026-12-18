use super::{Value, records};

fn cell(value: &Value) -> String {
    match value {
        Value::Null => "—".into(),
        Value::String(text) => text.replace(char::is_control, " "),
        _ => value.to_string(),
    }
}

fn render(rows: Vec<Vec<String>>) -> String {
    let mut widths = vec![0; rows[0].len()];
    for row in &rows {
        for (width, text) in widths.iter_mut().zip(row) {
            *width = (*width).max(text.chars().count());
        }
    }
    // Never pad each detail row to the size of the longest policy body.
    *widths.last_mut().unwrap() = 0;
    rows.into_iter()
        .map(|row| {
            row.iter()
                .zip(&widths)
                .map(|(text, width)| format!("{text:width$}"))
                .collect::<Vec<_>>()
                .join("  ")
                .trim_end()
                .to_owned()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn list(kind: &str, page: &Value, messages: &Value) -> String {
    let field = records::collection(kind).expect("validated kind");
    let records = page[field].as_array().expect("validated page");
    if records.is_empty() {
        return cell(&messages["empty"]);
    }
    let fact = match kind {
        "controls" => "applicability",
        "risks" => "treatment",
        _ => "status",
    };
    let mut rows = vec![
        ["id", "title", "owner", "version", fact]
            .map(|key| cell(&messages[key]))
            .to_vec(),
    ];
    for record in records {
        let first = |keys: &[&str]| {
            keys.iter()
                .map(|k| &record[*k])
                .find(|v| !v.is_null())
                .unwrap_or(&Value::Null)
        };
        let owner = first(&["owner", "reviewer", "assignee", "recordedBy"]);
        rows.push(vec![
            cell(&record["id"]),
            cell(first(&["title", "name", "systemName", "prompt"])),
            cell(owner.get("displayName").unwrap_or(owner)),
            cell(
                match first(&["revision", "currentRevision", "controlRevision"]) {
                    Value::Null => &record["currentVersion"]["version"],
                    version => version,
                },
            ),
            cell(match kind {
                "risks" => &record["treatment"]["strategy"],
                "controls" => &record["applicability"],
                _ => first(&["status", "currentState", "state", "group", "classification"]),
            }),
        ]);
    }
    let mut text = render(rows);
    for key in ["nextBefore", "nextAfter", "nextCursor"] {
        if !page[key].is_null() {
            text.push_str(&format!("\n{key}  {}", cell(&page[key])));
        }
    }
    text
}

pub fn detail(value: &Value, messages: &Value) -> String {
    fn fields(rows: &mut Vec<Vec<String>>, path: &str, value: &Value) {
        match value {
            Value::Object(map) if !map.is_empty() => {
                for (key, child) in map {
                    let name = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    fields(rows, &name, child);
                }
            }
            Value::Array(items) if !items.is_empty() => {
                for (index, child) in items.iter().enumerate() {
                    fields(rows, &format!("{path}[{index}]"), child);
                }
            }
            _ => rows.push(vec![path.replace(char::is_control, " "), cell(value)]),
        }
    }
    let mut rows = vec![vec![cell(&messages["field"]), cell(&messages["value"])]];
    fields(&mut rows, "", value);
    render(rows)
}
