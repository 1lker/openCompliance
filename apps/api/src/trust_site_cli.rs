//! CLI subcommands for the job of an installed server (deploy/cloud) that gets the certificate of
//! the Trust Center address chosen in the app.
//!
//! - `open-compliance-api trust-center-site` (read-only): prints, as JSON, the verified domain
//!   the job should hold a certificate for and what it reported last. No domain when none is
//!   verified, or when this server takes no address from the settings.
//! - `open-compliance-api trust-center-site certificate <domain> <ready|address|issuer>`: records
//!   how the job's request went, which the Trust Center settings then show.

use open_compliance_audit::trust_center::custom_domain::{
    self, CERTIFICATE_OUTCOMES, WantedCertificate,
};
use sqlx::Connection;

use crate::{config, database_options};

const COMMAND: &str = "trust-center-site";
const USAGE: &str =
    "Usage: open-compliance-api trust-center-site [certificate <domain> <ready|address|issuer>]";

/// Returns `Some(exit_code)` when the arguments name this command, or `None` otherwise.
pub(crate) async fn maybe_run(arguments: &[String]) -> Option<i32> {
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let result = match arguments.as_slice() {
        [COMMAND] => read().await,
        [COMMAND, "certificate", domain, outcome] if CERTIFICATE_OUTCOMES.contains(outcome) => {
            record(domain, outcome).await
        }
        [COMMAND, ..] => {
            eprintln!("{USAGE}");
            return Some(2);
        }
        _ => return None,
    };
    Some(match result {
        Ok(line) => {
            println!("{line}");
            0
        }
        Err(message) => {
            eprintln!("{message}");
            1
        }
    })
}

/// Whether this server serves the one address its settings choose: a Trust Center listener with
/// no fixed origin, as the running server decides it. A shared installation can serve one for
/// each workspace, and leaves their certificates to the operator's proxy.
fn takes_address_from_settings() -> bool {
    config::setting("OPEN_COMPLIANCE_TRUST_CENTER_BIND").is_some()
        && config::setting("OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN").is_none()
        && crate::deployment::Settings::read().mode == "single"
}

async fn connect() -> Result<sqlx::PgConnection, String> {
    let options = database_options()
        .map_err(|_| "DATABASE_URL (or DATABASE_URL_FILE) is not validly configured".to_owned())?;
    sqlx::PgConnection::connect_with(&options)
        .await
        .map_err(|_| "Could not connect to the configured PostgreSQL database".to_owned())
}

async fn read() -> Result<String, String> {
    let wanted = if takes_address_from_settings() {
        let mut connection = connect().await?;
        custom_domain::wanted_certificate(&mut connection)
            .await
            .map_err(|_| "Could not read the Trust Center settings".to_owned())?
    } else {
        WantedCertificate::none()
    };
    serde_json::to_string(&wanted).map_err(|_| "Could not print the answer".to_owned())
}

async fn record(domain: &str, outcome: &str) -> Result<String, String> {
    let mut connection = connect().await?;
    let recorded = custom_domain::record_certificate(&mut connection, domain, outcome)
        .await
        .map_err(|_| "Could not record the certificate's state".to_owned())?;
    Ok(format!("{{\"recorded\":{recorded}}}"))
}
