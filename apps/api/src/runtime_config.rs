//! Runtime access policy, PostgreSQL connection, and evidence directory configuration.

use std::{env, fs, io, num::NonZeroUsize, thread};

use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};

use crate::{access::AccessPolicy, approval_example, config, evidence_store::EvidenceStore};
use open_compliance_core::{connection_wait::CONNECTION_WAIT, trust_center_site};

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

/// Connections one server opens at most when the setting is unset, the machine is large enough
/// ([`default_database_connections`]) and the database admits enough ([`within_database_limit`]).
const DEFAULT_DATABASE_CONNECTIONS: u32 = 20;

/// Connections per processor core when the setting is unset. With more of them the queries only
/// wait for each other.
const DATABASE_CONNECTIONS_PER_CORE: u32 = 5;

/// Kilobytes of the machine's memory per connection when the setting is unset, so 10 connections
/// on 2 GB. PostgreSQL runs on the same machine in the bundled setup and keeps 50 to 180 MB for
/// each connection that has served the large screens.
const MACHINE_KB_PER_DATABASE_CONNECTION: u64 = 190 * 1024;

/// Fewest connections the setting allows, so scheduled work leaves some for people's requests.
const MIN_DATABASE_CONNECTIONS: u32 = 5;

/// The default for a server that may use `cores` processor cores, on a machine with `memory_kb` of
/// memory when that is known.
fn default_database_connections(cores: usize, memory_kb: Option<u64>) -> u32 {
    let for_cores = u32::try_from(cores)
        .unwrap_or(u32::MAX)
        .saturating_mul(DATABASE_CONNECTIONS_PER_CORE);
    let for_memory = memory_kb.map_or(u32::MAX, |kb| {
        u32::try_from(kb / MACHINE_KB_PER_DATABASE_CONNECTION).unwrap_or(u32::MAX)
    });
    for_cores
        .min(for_memory)
        .clamp(MIN_DATABASE_CONNECTIONS, DEFAULT_DATABASE_CONNECTIONS)
}

/// The machine's memory in kilobytes, or none where the system has no `/proc/meminfo`. In a
/// container this is the host's: the container's own limit says nothing about PostgreSQL, which
/// runs outside it.
fn machine_memory_kb() -> Option<u64> {
    fs::read_to_string("/proc/meminfo")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse()
        .ok()
}

/// The most connections the pool opens: the setting, or its default.
fn database_connections(lookup: config::Lookup<'_>) -> io::Result<u32> {
    let Some(value) = lookup(DATABASE_CONNECTIONS_SETTING) else {
        // The cores this process may use: a container's processor limit counts, not only the host.
        let cores = thread::available_parallelism().map_or(1, NonZeroUsize::get);
        return Ok(default_database_connections(cores, machine_memory_kb()));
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

/// Whether [`DATABASE_CONNECTIONS_SETTING`] is unset or a value the server starts with.
pub(crate) fn check_database_connections() -> io::Result<Option<u32>> {
    let connections = database_connections(&config::environment)?;
    Ok(config::environment(DATABASE_CONNECTIONS_SETTING).map(|_| connections))
}

/// The server's connection pool. It opens connections as requests need them and closes idle ones.
/// A request that waits longer than the acquire timeout for a connection fails, so no request may
/// hold one while a client is still sending.
pub(crate) fn database_pool() -> io::Result<PgPoolOptions> {
    let connections = database_connections(&config::environment)?;
    Ok(PgPoolOptions::new()
        .max_connections(connections)
        .acquire_timeout(CONNECTION_WAIT)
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

/// Fits `pool` to what the database admits. When PostgreSQL refuses a pool that is below its own
/// maximum, the request keeps asking for a new connection and never takes one that becomes free
/// meanwhile, so a maximum the database does not admit is worse than a small one. Without the setting, the server
/// takes at most half of what the database admits, which leaves the rest to backups, commands and
/// a second server during an update. A value someone set is kept, with a warning.
pub(crate) async fn within_database_limit(
    pool: PgPoolOptions,
    options: &PgConnectOptions,
) -> Result<PgPoolOptions, sqlx::Error> {
    let reader = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(CONNECTION_WAIT)
        .connect_with(options.clone())
        .await?;
    let admitted = admitted_connections(&reader).await;
    reader.close().await;
    let asked = pool.get_max_connections();
    let is_set = config::environment(DATABASE_CONNECTIONS_SETTING).is_some();
    let Ok(admitted) = admitted else {
        tracing::warn!("Could not read how many connections the database admits");
        return Ok(if is_set {
            pool
        } else {
            pool.max_connections(MIN_DATABASE_CONNECTIONS)
        });
    };
    if is_set {
        if asked > admitted {
            tracing::warn!(
                asked,
                admitted,
                "{DATABASE_CONNECTIONS_SETTING} is higher than the database admits; lower it"
            );
        }
        return Ok(pool);
    }
    let share = (admitted / 2)
        .clamp(MIN_DATABASE_CONNECTIONS, asked)
        .min(admitted);
    if share < asked {
        tracing::warn!(
            connections = share,
            admitted,
            "The database admits few connections, so this server opens fewer than its default"
        );
    } else {
        tracing::info!(
            connections = share,
            "This server opens at most this many database connections"
        );
    }
    Ok(pool.max_connections(share))
}

/// Connections PostgreSQL admits for this role on this database, at least one: the lowest of the
/// server's limit without its reserved places, the database's and the role's.
async fn admitted_connections(pool: &PgPool) -> Result<u32, sqlx::Error> {
    let admitted: i32 = sqlx::query_scalar(
        "SELECT GREATEST(1, LEAST(
             current_setting('max_connections')::integer
                 - current_setting('superuser_reserved_connections')::integer
                 - COALESCE(current_setting('reserved_connections', true)::integer, 0),
             NULLIF(db.datconnlimit, -1),
             NULLIF(role.rolconnlimit, -1)))
         FROM pg_database db, pg_roles role
         WHERE db.datname = current_database() AND role.rolname = session_user",
    )
    .fetch_one(pool)
    .await?;
    Ok(admitted.unsigned_abs())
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
