//! The database migrations in `apps/api/migrations`, embedded once for every API crate.

use sqlx::migrate::Migrator;

pub static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");
