//! Runtime access policy, PostgreSQL connection, and evidence directory configuration.

use std::{env, fs, io, time::Duration};

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

use crate::{access::AccessPolicy, approval_example, config, evidence_store::EvidenceStore};
use open_compliance_core::trust_center_site;

pub(crate) const DEFAULT_BIND: &str = "127.0.0.1:3000";

pub(crate) struct RuntimeAccess {
    pub(crate) policy: AccessPolicy,
    pub(crate) seed_demo: bool,
    pub(crate) seed_example: bool,
    /// The approval example is served to the public, read-only (`PUBLIC_EXAMPLE=true`).
    pub(crate) public_example: bool,
    /// The public Trust Center site's own listener, when `OPEN_COMPLIANCE_TRUST_CENTER_BIND` is set.
    pub(crate) trust_center_bind: Option<std::net::SocketAddr>,
}

pub(crate) fn runtime_access_configuration() -> io::Result<RuntimeAccess> {
    let seed_demo = env::var("DEMO_DATA").is_ok_and(|value| value == "true");
    let seed_example = approval_example::requested();
    let mut policy = AccessPolicy::with_demo(
        &config::environment("APP_ORIGIN").unwrap_or_else(|| "http://127.0.0.1:3000".into()),
        seed_demo,
        env::var("PUBLIC_DEMO").is_ok_and(|value| value == "true"),
        env::var("PUBLIC_DEMO_HOSTED").is_ok_and(|value| value == "true"),
    )?;
    policy.multi_workspace = crate::deployment::Settings::read().mode == "multi";
    if policy.multi_workspace {
        crate::deployment::require_unbound_connectors()?;
        if seed_demo || seed_example {
            return Err(io::Error::other("multi mode requires a private deployment"));
        }
    }
    let trust_center = trust_center_site::configure(&config::setting, policy.origin())?;
    if trust_center.site.is_some() && policy.public_demo {
        return Err(io::Error::other(
            "the public demo serves no Trust Center site; unset OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN",
        ));
    }
    let site_fixed = trust_center.site.is_some();
    if let Some(site) = trust_center.site {
        policy.fix_trust_center(site);
    }
    let public_example = approval_example::public_requested();
    if public_example && !seed_example {
        return Err(io::Error::other("PUBLIC_EXAMPLE requires APPROVAL_EXAMPLE"));
    }
    if seed_example {
        if seed_demo || policy.public_demo {
            return Err(io::Error::other(
                "the approval example cannot be combined with DEMO_DATA or PUBLIC_DEMO",
            ));
        }
        // Served privately, the example lets anyone who reaches it change it, so it keeps to a
        // loopback origin. The public example (`PUBLIC_EXAMPLE`) refuses every change instead,
        // and may answer on an HTTPS origin.
        if policy.secure() && !public_example {
            return Err(io::Error::other(
                "the approval example requires a private loopback HTTP origin, \
                 or PUBLIC_EXAMPLE to serve it read-only on an HTTPS origin",
            ));
        }
        if public_example && site_fixed {
            return Err(io::Error::other(
                "the public example serves no Trust Center site; unset OPEN_COMPLIANCE_TRUST_CENTER_ORIGIN",
            ));
        }
        approval_example::require_local_settings()?;
    }
    // A listener without a fixed origin serves the address a workspace verifies in its Trust
    // Center settings, on shared hosting each workspace's own. The demo and the public example
    // publish no such site.
    let trust_center_bind = if site_fixed {
        trust_center.bind
    } else if policy.public_demo || public_example {
        None
    } else {
        if trust_center.bind.is_some() {
            policy.trust_center_from_settings();
        }
        trust_center.bind
    };
    Ok(RuntimeAccess {
        policy,
        seed_demo,
        seed_example,
        public_example,
        trust_center_bind,
    })
}

/// Environment variable setting the most PostgreSQL connections one server process opens.
const DATABASE_CONNECTIONS_SETTING: &str = "OPEN_COMPLIANCE_DATABASE_MAX_CONNECTIONS";

/// Connections one server opens at most when the setting is unset. PostgreSQL admits 100 by
/// default, so this leaves room for backups, operator commands and a second server.
const DEFAULT_DATABASE_CONNECTIONS: u32 = 20;

/// Fewest connections the setting allows, so scheduled work leaves some for people's requests.
const MIN_DATABASE_CONNECTIONS: u32 = 5;

/// How long a request waits for a free connection before it answers `503 server_busy`: a little
/// less than the 10 seconds after which the web app gives up on a read (`REQUEST_TIMEOUT_MS`).
const DATABASE_CONNECTION_WAIT: Duration = Duration::from_secs(8);

/// The most connections the pool opens: the setting, or its default.
fn database_connections(lookup: config::Lookup<'_>) -> io::Result<u32> {
    let Some(value) = lookup(DATABASE_CONNECTIONS_SETTING) else {
        return Ok(DEFAULT_DATABASE_CONNECTIONS);
    };
    value
        .trim()
        .parse()
        .ok()
        .filter(|connections| *connections >= MIN_DATABASE_CONNECTIONS)
        .ok_or_else(|| {
            config::invalid_setting(
                DATABASE_CONNECTIONS_SETTING,
                &format!("must be a whole number of at least {MIN_DATABASE_CONNECTIONS}"),
            )
        })
}

/// The server's connection pool. It opens connections as requests need them and closes idle ones.
/// A request that waits longer than the acquire timeout for a connection fails, so no request may
/// hold one while a client is still sending.
pub(crate) fn database_pool() -> io::Result<PgPoolOptions> {
    let connections = database_connections(&config::environment)?;
    Ok(PgPoolOptions::new()
        .max_connections(connections)
        .acquire_timeout(DATABASE_CONNECTION_WAIT)
        // The screens read through large queries that touch few rows. PostgreSQL would compile one
        // for up to fifteen seconds before running it for a fraction of a second. A statement and
        // not a startup option, which PgBouncer refuses: there the connection would fail.
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET jit = off")
                    .execute(connection)
                    .await
                    .map(|_| ())
            })
        }))
}

pub(crate) fn database_options() -> io::Result<PgConnectOptions> {
    let invalid_url = || io::Error::other("Invalid PostgreSQL connection URL");
    let source = match (
        config::environment_os("DATABASE_URL"),
        config::environment_os("DATABASE_URL_FILE"),
    ) {
        (Some(url), None) => url.into_string().map_err(|_| invalid_url())?,
        (None, Some(path)) => fs::read_to_string(path)
            .map_err(|_| io::Error::other("Could not read the PostgreSQL connection URL file"))?,
        _ => {
            return Err(io::Error::other(
                "Configure exactly one of DATABASE_URL or DATABASE_URL_FILE",
            ));
        }
    };
    let url = source
        .strip_suffix("\r\n")
        .or_else(|| source.strip_suffix('\n'))
        .unwrap_or(&source);
    if url.is_empty() || url.chars().any(char::is_control) {
        return Err(invalid_url());
    }
    Ok(url
        .parse::<PgConnectOptions>()
        .map_err(|_| invalid_url())?
        .options([("timezone", "UTC")]))
}

/// The private evidence store the commands and the check use: the one
/// `OPEN_COMPLIANCE_EVIDENCE_DIRECTORY` names or, in the approval example, its default directory.
pub(crate) fn configured_evidence_store() -> io::Result<Option<EvidenceStore>> {
    environment_evidence_store(false)
}

/// Only the app's own start creates the example's default directory (`create_example_default`).
pub(crate) fn environment_evidence_store(
    create_example_default: bool,
) -> io::Result<Option<EvidenceStore>> {
    let working_directory = approval_example::requested()
        .then(env::current_dir)
        .transpose()?;
    approval_example::evidence_store(
        config::environment_os("OPEN_COMPLIANCE_EVIDENCE_DIRECTORY"),
        working_directory.as_deref(),
        create_example_default,
    )
}

pub(crate) fn required_evidence_store() -> io::Result<EvidenceStore> {
    configured_evidence_store()?
        .ok_or_else(|| io::Error::other("OPEN_COMPLIANCE_EVIDENCE_DIRECTORY is required"))
}
