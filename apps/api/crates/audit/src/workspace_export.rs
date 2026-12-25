//! Field inventory for open-compliance-workspace-v1. No runtime entry point.
//! Every exported path is relative to the selected workspace. Rows outside
//! that path are always excluded (other workspace), even for shared objects.

use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reason {
    Installation,
    Secret,
    SignIn,
    Operational,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class<T> {
    Export(T),
    Never(Reason),
    InstallationLevel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Owner {
    Root,
    Workspace,
    // Same-named columns on the child and parent, in foreign key order.
    Parent(&'static str, &'static [&'static str]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    Portable,
    // Requires a typed projection (structured data, URLs or access-sensitive
    // values). Never copy the raw value or follow unchecked references.
    Project,
}

struct Table {
    name: &'static str,
    scope: Class<Owner>,
    fields: &'static [(Class<Field>, &'static [&'static str])],
}

mod v1;

fn sensitive(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    [
        "sealed",
        "token",
        "hash",
        "secret",
        "password",
        "credential",
        "private_key",
        "checksum",
        "md5",
        "sha1",
        "sha224",
        "sha256",
        "sha384",
        "sha512",
        "fingerprint",
        "digest",
    ]
    .iter()
    .any(|marker| name.contains(marker))
}

/// Called immediately after migration on the recovery test's empty source.
pub async fn assert_inventory(pool: &sqlx::PgPool) {
    // Include SQLx's ledger, domains (by declared type name), partitions and
    // even a zero-column table. Ordinary views are derived, never row sources.
    type Column = (String, Option<String>, Option<String>, Option<bool>);
    let columns: Vec<Column> = sqlx::query_as(
        "SELECT c.relname::text, a.attname::text, t.typname::text, a.attnotnull
         FROM pg_class c
         LEFT JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
         LEFT JOIN pg_type t ON t.oid=a.atttypid
         WHERE c.relnamespace='public'::regnamespace AND c.relkind IN ('r','p','f','m')",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut schema = BTreeMap::new();
    for (table, name, ty, required) in columns {
        let fields = schema.entry(table).or_insert_with(BTreeMap::new);
        if let Some(name) = name {
            fields.insert(name, (ty.unwrap(), required.unwrap()));
        }
    }

    let mut inventory = BTreeMap::new();
    for table in v1::TABLES {
        assert!(
            inventory.insert(table.name, table).is_none(),
            "duplicate {}",
            table.name
        );
    }
    assert_eq!(inventory["workspaces"].scope, Class::Export(Owner::Root));
    for name in schema.keys() {
        assert!(
            inventory.contains_key(name.as_str()),
            "unclassified table {name}"
        );
    }

    assert_evidence_files_are_referenced(pool).await;

    for (&name, table) in &inventory {
        let mut remaining = schema
            .get(name)
            .unwrap_or_else(|| panic!("stale table {name}"))
            .clone();
        let mut exported = Vec::new();
        for &(class, fields) in table.fields {
            for &field in fields {
                let (ty, _) = remaining
                    .remove(field)
                    .unwrap_or_else(|| panic!("unknown or duplicate {name}.{field}"));
                if let Class::Export(_) = class {
                    let calendar = matches!(
                        (name, field),
                        ("member_notification_settings", "digest_cadence")
                            | (
                                "workspace_notification_settings",
                                "digest_hour_utc" | "weekly_digest_day"
                            )
                    );
                    assert!(
                        (calendar || !sensitive(field)) && !sensitive(&ty),
                        "sensitive {name}.{field} ({ty})"
                    );
                    exported.push(field);
                }
            }
        }
        assert!(remaining.is_empty(), "unclassified {name}: {remaining:?}");
        let Class::Export(owner) = table.scope else {
            assert!(exported.is_empty(), "export from excluded {name}");
            continue;
        };
        let key = match owner {
            Owner::Root => {
                assert_eq!(name, "workspaces");
                "id"
            }
            Owner::Workspace => "workspace_id",
            Owner::Parent(parent, keys) => {
                assert_parent_key(pool, name, parent, keys).await;
                for &field in keys {
                    let parent_exports_key =
                        inventory[parent].fields.iter().any(|(class, fields)| {
                            matches!(class, Class::Export(_)) && fields.contains(&field)
                        });
                    assert!(
                        parent_exports_key && exported.contains(&field) && schema[name][field].1,
                        "missing join key {name}.{field} to {parent}"
                    );
                }
                let mut ancestor = parent;
                let mut seen = vec![name];
                loop {
                    assert!(!seen.contains(&ancestor), "ownership cycle from {name}");
                    seen.push(ancestor);
                    match inventory[ancestor].scope {
                        Class::Export(Owner::Workspace | Owner::Root) => break,
                        Class::Export(Owner::Parent(next, _)) => ancestor = next,
                        _ => panic!("excluded ancestor of {name}"),
                    }
                }
                continue;
            }
        };
        assert!(
            exported.contains(&key) && schema[name][key].0 == "text" && schema[name][key].1,
            "missing workspace path for {name}"
        );
    }
}

/// Tables that describe a file by name and digest but keep only what was read from it.
const FILES_NOT_KEPT: [&str; 4] = [
    "migration_imports",
    "people_joins_screening_imports",
    "people_joins_training_imports",
    "questionnaire_answer_imports",
];

/// A stored file is removed once `evidence_object_references` names no live record for it. A table
/// that describes a file and is missing there would lose its files.
async fn assert_evidence_files_are_referenced(pool: &sqlx::PgPool) {
    let missing: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c
         WHERE c.relnamespace='public'::regnamespace AND c.relkind IN ('r','p')
           AND EXISTS (SELECT FROM pg_attribute a WHERE a.attrelid=c.oid AND NOT a.attisdropped
                       AND a.attname ~ '(file_name|original_name|content_type|size_bytes)$')
           AND EXISTS (SELECT FROM pg_attribute a WHERE a.attrelid=c.oid AND NOT a.attisdropped
                       AND a.atttypid='text'::regtype AND a.attname ~ '(digest|sha256|hash)$')
           AND NOT EXISTS (SELECT FROM pg_rewrite r JOIN pg_depend d
                           ON d.classid='pg_rewrite'::regclass AND d.objid=r.oid
                           WHERE r.ev_class='evidence_object_references'::regclass
                             AND d.refclassid='pg_class'::regclass AND d.refobjid=c.oid)
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(
        missing, FILES_NOT_KEPT,
        "add a table that keeps files to the view evidence_object_references, or here if it keeps none"
    );
}

async fn assert_parent_key(pool: &sqlx::PgPool, name: &str, parent: &str, keys: &[&str]) {
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_constraint f
         WHERE f.contype='f' AND f.convalidated
           AND f.conrelid=to_regclass('public.' || $1)
           AND f.confrelid=to_regclass('public.' || $2)
           AND ARRAY(SELECT a.attname::text FROM unnest(f.conkey) WITH ORDINALITY k(n,i)
                     JOIN pg_attribute a ON a.attrelid=f.conrelid AND a.attnum=k.n ORDER BY i)=$3
           AND ARRAY(SELECT a.attname::text FROM unnest(f.confkey) WITH ORDINALITY k(n,i)
                     JOIN pg_attribute a ON a.attrelid=f.confrelid AND a.attnum=k.n ORDER BY i)=$3)",
    )
    .bind(name)
    .bind(parent)
    .bind(keys)
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(valid, "invalid parent key for {name}");
}
