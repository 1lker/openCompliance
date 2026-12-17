//! Sign-in throttling for `POST /api/session`: limits repeated failed access-code attempts per
//! source IP and per workspace member, with explicit opt-in trusted proxy handling so untrusted
//! clients cannot spoof `X-Forwarded-For`, and records one summarized Activity event per throttle
//! window burst without exposing access codes or secrets.

use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{HeaderMap, request::Parts},
};
use sqlx::PgPool;

use crate::{
    access::{DEMO_WORKSPACE, WORKSPACE as EXAMPLE_WORKSPACE},
    config::{Lookup, invalid_setting, setting},
};

/// Setting naming the maximum failed sign-in attempts allowed from one source IP within a
/// throttle window before further attempts from that source receive `429 Too Many Requests`.
pub const SOURCE_MAX_ATTEMPTS_SETTING: &str = "OPEN_COMPLIANCE_SIGN_IN_SOURCE_MAX_ATTEMPTS";
/// Setting naming the per-source throttle window duration, in seconds.
pub const SOURCE_WINDOW_SECONDS_SETTING: &str = "OPEN_COMPLIANCE_SIGN_IN_SOURCE_WINDOW_SECONDS";
/// Setting naming the maximum failed sign-in attempts allowed against one workspace member
/// within a throttle window before further attempts for that member receive
/// `429 Too Many Requests`.
pub const MEMBER_MAX_ATTEMPTS_SETTING: &str = "OPEN_COMPLIANCE_SIGN_IN_MEMBER_MAX_ATTEMPTS";
/// Setting naming the per-member throttle window duration, in seconds.
pub const MEMBER_WINDOW_SECONDS_SETTING: &str = "OPEN_COMPLIANCE_SIGN_IN_MEMBER_WINDOW_SECONDS";
/// Opt-in comma-separated list of trusted reverse-proxy IP addresses or CIDR ranges whose
/// `X-Forwarded-For` header may supply the client source IP. Unset by default so untrusted
/// clients cannot spoof `X-Forwarded-For`.
pub const TRUSTED_PROXY_IPS_SETTING: &str = "OPEN_COMPLIANCE_TRUSTED_PROXY_IPS";

pub const DEFAULT_SIGNUP_MAIL_PER_HOUR: u32 = 200;
const SIGNUP_POLICY_LIMIT: u32 = 60;
const SIGNUP_POLICY_WINDOW: Duration = Duration::from_secs(60);
const SIGNUP_WINDOW: Duration = Duration::from_secs(15 * 60);
const SIGNUP_SOURCE_LIMIT: u32 = 8;
const SIGNUP_CONFIRMATION_LIMIT: u32 = 20;
const SIGNUP_DOMAIN_LIMIT: u32 = 20;
const SIGNUP_MAILBOX_LIMIT: u32 = 3;
const SIGNUP_IPV6_PREFIX: u32 = 64;

/// Prefix grouping applies only to registration. Preserve IPv4-mapped address handling.
fn signup_source(source: IpAddr) -> IpAddr {
    match canonical_ip(source) {
        IpAddr::V6(ip) => {
            IpAddr::V6((u128::from(ip) & (u128::MAX << (128 - SIGNUP_IPV6_PREFIX))).into())
        }
        v4 => v4,
    }
}

/// Alias handling is for rate accounting only. Never change the verified recipient.
fn signup_inbox(local: &str, domain: &str) -> String {
    let local = local.split_once('+').map_or(local, |(base, _)| base);
    match domain {
        "gmail.com" | "googlemail.com" => format!("{}@gmail.com", local.replace('.', "")),
        _ => format!("{local}@{domain}"),
    }
}

/// Default failed-attempt limit per source IP within a throttle window.
///
/// Source: NIST SP 800-63B Section 5.2.2 ("Rate Limiting (Throttling)"), which requires verifiers
/// to limit consecutive failed authentication attempts to no more than 100. Set above the
/// per-member default per the OWASP Authentication Cheat Sheet so legitimate users sharing a
/// corporate NAT or VPN gateway are not locked out by a few individual typos.
pub const DEFAULT_SOURCE_MAX_ATTEMPTS: u32 = 100;

/// Default throttle window duration per source IP, in seconds (30 minutes).
///
/// Source: PCI DSS v4.0.1 Requirement 8.3.4 ("Setting the lockout duration to a minimum of
/// 30 minutes or until the user's identity is confirmed").
pub const DEFAULT_SOURCE_WINDOW_SECONDS: u64 = 1800;

/// Default failed-attempt limit per workspace member within a throttle window.
///
/// Source: PCI DSS v4.0.1 Requirement 8.3.4 ("Invalid authentication attempts are limited by:
/// Locking out the user ID after not more than 10 attempts"), also strictly within NIST SP
/// 800-63B Section 5.2.2's 100-attempt ceiling.
pub const DEFAULT_MEMBER_MAX_ATTEMPTS: u32 = 10;

/// Default throttle window duration per workspace member, in seconds (30 minutes).
///
/// Source: PCI DSS v4.0.1 Requirement 8.3.4 ("Setting the lockout duration to a minimum of
/// 30 minutes or until the user's identity is confirmed").
pub const DEFAULT_MEMBER_WINDOW_SECONDS: u64 = 1800;

/// `access_events.kind` for one summarized burst of throttled sign-in failures.
pub const THROTTLED_EVENT_KIND: &str = "sign_in_throttled";
/// `access_events.member_id` used when no workspace member was identified by a per-source burst
/// of unknown codes. Matches `^[a-z0-9_-]{1,64}$`.
pub const SYSTEM_MEMBER_ID: &str = "system";

/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to plain IPv4 so proxy allowlists
/// and per-source buckets treat dual-stack loopback/peer addresses consistently.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// An IPv4 or IPv6 address or CIDR range used to match trusted reverse proxies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpNetwork {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpNetwork {
    /// Parses a single IP address (`127.0.0.1`, `::1`) or CIDR range (`172.16.0.0/12`,
    /// `2001:db8::/32`).
    pub fn parse(raw: &str) -> Result<Self, io::Error> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(invalid_setting(
                TRUSTED_PROXY_IPS_SETTING,
                "contains an empty entry",
            ));
        }
        let invalid = || {
            invalid_setting(
                TRUSTED_PROXY_IPS_SETTING,
                "must contain valid IP addresses or CIDR ranges",
            )
        };
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            if prefix_part.contains('/') {
                return Err(invalid());
            }
            let ip: IpAddr = ip_part.trim().parse().map_err(|_| invalid())?;
            let prefix: u32 = prefix_part.trim().parse().map_err(|_| invalid())?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        return Err(invalid());
                    }
                    let mask = ipv4_mask(prefix);
                    Ok(Self::V4 {
                        network: u32::from(v4) & mask,
                        mask,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        return Err(invalid());
                    }
                    if let Some(v4) = v6.to_ipv4_mapped()
                        && prefix >= 96
                    {
                        let mask = ipv4_mask(prefix - 96);
                        return Ok(Self::V4 {
                            network: u32::from(v4) & mask,
                            mask,
                        });
                    }
                    let mask = ipv6_mask(prefix);
                    Ok(Self::V6 {
                        network: u128::from(v6) & mask,
                        mask,
                    })
                }
            }
        } else {
            let ip: IpAddr = trimmed.parse().map_err(|_| invalid())?;
            match canonical_ip(ip) {
                IpAddr::V4(v4) => Ok(Self::V4 {
                    network: u32::from(v4),
                    mask: u32::MAX,
                }),
                IpAddr::V6(v6) => Ok(Self::V6 {
                    network: u128::from(v6),
                    mask: u128::MAX,
                }),
            }
        }
    }

    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, canonical_ip(ip)) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            _ => false,
        }
    }
}

const fn ipv4_mask(prefix: u32) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

const fn ipv6_mask(prefix: u32) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

/// Deployment settings for `POST /api/session` throttling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub source_max_attempts: u32,
    pub source_window_seconds: u64,
    pub member_max_attempts: u32,
    pub member_window_seconds: u64,
    pub trusted_proxies: Vec<IpNetwork>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            source_max_attempts: DEFAULT_SOURCE_MAX_ATTEMPTS,
            source_window_seconds: DEFAULT_SOURCE_WINDOW_SECONDS,
            member_max_attempts: DEFAULT_MEMBER_MAX_ATTEMPTS,
            member_window_seconds: DEFAULT_MEMBER_WINDOW_SECONDS,
            trusted_proxies: Vec::new(),
        }
    }
}

/// Reads sign-in throttle settings from the process environment. Any invalid value stops startup.
pub fn configure() -> io::Result<Settings> {
    configure_from(&setting)
}

pub fn configure_from(lookup: Lookup<'_>) -> io::Result<Settings> {
    let positive_i32 = |key: &str, default: i32| -> io::Result<i32> {
        lookup(key).map_or(Ok(default), |value| {
            value
                .trim()
                .parse::<i32>()
                .ok()
                .filter(|number| *number > 0)
                .ok_or_else(|| invalid_setting(key, "must be a whole number greater than zero"))
        })
    };
    let source_max_attempts = u32::try_from(positive_i32(
        SOURCE_MAX_ATTEMPTS_SETTING,
        i32::try_from(DEFAULT_SOURCE_MAX_ATTEMPTS).expect("default fits in i32"),
    )?)
    .expect("positive i32 fits in u32");
    let source_window_seconds = u64::try_from(positive_i32(
        SOURCE_WINDOW_SECONDS_SETTING,
        i32::try_from(DEFAULT_SOURCE_WINDOW_SECONDS).expect("default fits in i32"),
    )?)
    .expect("positive i32 fits in u64");
    let member_max_attempts = u32::try_from(positive_i32(
        MEMBER_MAX_ATTEMPTS_SETTING,
        i32::try_from(DEFAULT_MEMBER_MAX_ATTEMPTS).expect("default fits in i32"),
    )?)
    .expect("positive i32 fits in u32");
    let member_window_seconds = u64::try_from(positive_i32(
        MEMBER_WINDOW_SECONDS_SETTING,
        i32::try_from(DEFAULT_MEMBER_WINDOW_SECONDS).expect("default fits in i32"),
    )?)
    .expect("positive i32 fits in u64");

    let trusted_proxies = match lookup(TRUSTED_PROXY_IPS_SETTING) {
        None => Vec::new(),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                trimmed
                    .split(',')
                    .map(IpNetwork::parse)
                    .collect::<Result<Vec<_>, _>>()?
            }
        }
    };

    Ok(Settings {
        source_max_attempts,
        source_window_seconds,
        member_max_attempts,
        member_window_seconds,
        trusted_proxies,
    })
}

/// Optional TCP peer address extracted from `ConnectInfo<SocketAddr>`. Returns `None` in
/// in-process `Router::oneshot` calls that do not attach `ConnectInfo`.
#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(pub Option<SocketAddr>);

impl<S> FromRequestParts<S> for PeerAddr
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(addr)| *addr),
        ))
    }
}

/// Identifies a workspace member targeted by a sign-in attempt.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MemberTarget {
    pub workspace_id: String,
    pub member_id: String,
}

/// Which throttle boundary tripped on a burst of failed sign-in attempts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThrottleScope {
    Source,
    Member,
}

impl ThrottleScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Member => "member",
        }
    }
}

/// Source-limit details preserved when one failed attempt simultaneously trips both the per-member
/// and per-source thresholds, so persistence can fall through to a `source`-scoped Activity event
/// if the targeted member does not exist in a real private workspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SourceThrottleFallback {
    attempts: u32,
    window_seconds: u64,
}

/// One summarized burst emitted at most once per throttle window when repeated failures reach the
/// configured limit. Carries no access codes or credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThrottledSummary {
    pub scope: ThrottleScope,
    pub attempts: u32,
    pub window_seconds: u64,
    pub source: IpAddr,
    pub target: Option<MemberTarget>,
    source_fallback: Option<SourceThrottleFallback>,
}

type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

#[derive(Clone, Copy, Debug)]
struct Bucket {
    window_started_at: Instant,
    failures: u32,
    activity_recorded: bool,
}

impl Bucket {
    fn remaining_seconds(self, window: Duration, now: Instant) -> Option<u64> {
        let elapsed = now.saturating_duration_since(self.window_started_at);
        if elapsed >= window {
            return None;
        }
        let remaining = window.saturating_sub(elapsed);
        let seconds = remaining
            .as_secs()
            .saturating_add(u64::from(remaining.subsec_nanos() > 0));
        Some(seconds.max(1))
    }
}

struct BucketTable<K> {
    buckets: HashMap<K, Bucket>,
    expiry: VecDeque<(Instant, K)>,
}

impl<K> Default for BucketTable<K> {
    fn default() -> Self {
        Self {
            buckets: HashMap::new(),
            expiry: VecDeque::new(),
        }
    }
}

impl<K> BucketTable<K>
where
    K: Eq + std::hash::Hash + Clone,
{
    fn prune_expired(&mut self, window: Duration, now: Instant) {
        while let Some((started_at, _)) = self.expiry.front() {
            if now.saturating_duration_since(*started_at) < window {
                break;
            }
            let (_, key) = self.expiry.pop_front().expect("front entry exists");
            if self
                .buckets
                .get(&key)
                .is_some_and(|bucket| bucket.remaining_seconds(window, now).is_none())
            {
                self.buckets.remove(&key);
            }
        }
    }

    fn bump(&mut self, key: K, window: Duration, now: Instant) -> &mut Bucket {
        self.prune_expired(window, now);
        match self.buckets.entry(key) {
            Entry::Occupied(mut entry) => {
                if entry.get().remaining_seconds(window, now).is_none() {
                    self.expiry.push_back((now, entry.key().clone()));
                    *entry.get_mut() = Bucket {
                        window_started_at: now,
                        failures: 1,
                        activity_recorded: false,
                    };
                } else {
                    let bucket = entry.get_mut();
                    bucket.failures = bucket.failures.saturating_add(1);
                }
                entry.into_mut()
            }
            Entry::Vacant(entry) => {
                self.expiry.push_back((now, entry.key().clone()));
                entry.insert(Bucket {
                    window_started_at: now,
                    failures: 1,
                    activity_recorded: false,
                })
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.buckets.len()
    }

    #[cfg(test)]
    fn contains_key(&self, key: &K) -> bool {
        self.buckets.contains_key(key)
    }
}

#[derive(Default)]
struct State {
    sources: BucketTable<IpAddr>,
    platform: BucketTable<IpAddr>,
    signup_policies: BucketTable<IpAddr>,
    signup_sources: BucketTable<IpAddr>,
    signup_confirmations: BucketTable<IpAddr>,
    signup_domains: BucketTable<(IpAddr, String)>,
    confirmation_domains: BucketTable<(IpAddr, String)>,
    signup_mailboxes: BucketTable<String>,
    saml_starts: BucketTable<IpAddr>,
    saml_callbacks: BucketTable<IpAddr>,
    members: BucketTable<MemberTarget>,
}

/// Separate budgets keep unsolicited callbacks from exhausting sign-in starts or recovery.
pub enum SamlEndpoint {
    Start,
    Callback,
}

/// Shared, thread-safe in-process sign-in throttle state carried by the router as an `Extension`.
#[derive(Clone)]
pub struct SignInThrottle {
    settings: Arc<Settings>,
    state: Arc<Mutex<State>>,
    clock: Clock,
}

impl Default for SignInThrottle {
    fn default() -> Self {
        Self::new(Settings::default())
    }
}

impl SignInThrottle {
    pub fn new(settings: Settings) -> Self {
        Self {
            settings: Arc::new(settings),
            state: Arc::new(Mutex::new(State::default())),
            clock: Arc::new(Instant::now),
        }
    }

    pub fn from_env() -> io::Result<Self> {
        Ok(Self::new(configure()?))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_clock(settings: Settings, clock: Clock) -> Self {
        Self {
            settings: Arc::new(settings),
            state: Arc::new(Mutex::new(State::default())),
            clock,
        }
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Resolves the request's source IP. `X-Forwarded-For` is consulted ONLY when the TCP peer
    /// address belongs to `OPEN_COMPLIANCE_TRUSTED_PROXY_IPS`; otherwise it is ignored so
    /// untrusted callers cannot spoof their source address.
    pub fn source_ip(&self, peer: PeerAddr, headers: &HeaderMap) -> IpAddr {
        resolve_source_ip(peer.0, headers, &self.settings.trusted_proxies)
    }

    pub fn admit_signup_policy(&self, source: IpAddr) -> Result<(), crate::AppError> {
        let now = (self.clock)();
        let window = SIGNUP_POLICY_WINDOW;
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let bucket = state
            .signup_policies
            .bump(signup_source(source), window, now);
        if bucket.failures > SIGNUP_POLICY_LIMIT {
            return Err(crate::access::ended::rate_limited_error(
                bucket.remaining_seconds(window, now).unwrap_or(1),
            ));
        }
        Ok(())
    }

    /// Distinct budgets ensure an attacker cannot exhaust confirmations by requesting mail.
    pub fn admit_signup_source(
        &self,
        source: IpAddr,
        confirmation: bool,
    ) -> Result<(), crate::AppError> {
        let now = (self.clock)();
        let window = SIGNUP_WINDOW;
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let (table, limit) = if confirmation {
            (&mut state.signup_confirmations, SIGNUP_CONFIRMATION_LIMIT)
        } else {
            (&mut state.signup_sources, SIGNUP_SOURCE_LIMIT)
        };
        let bucket = table.bump(signup_source(source), window, now);
        if bucket.failures > limit {
            return Err(crate::access::ended::rate_limited_error(
                bucket.remaining_seconds(window, now).unwrap_or(1),
            ));
        }
        Ok(())
    }

    pub fn admit_signup_email(
        &self,
        source: IpAddr,
        email: &str,
        confirmation: bool,
    ) -> Result<(), crate::AppError> {
        let email = email.to_ascii_lowercase();
        let (local, domain) = email.rsplit_once('@').ok_or_else(crate::errors::invalid)?;
        let now = (self.clock)();
        let window = SIGNUP_WINDOW;
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let domains = if confirmation {
            &mut state.confirmation_domains
        } else {
            &mut state.signup_domains
        };
        let bucket = domains.bump((signup_source(source), domain.to_owned()), window, now);
        if bucket.failures > SIGNUP_DOMAIN_LIMIT {
            return Err(crate::access::ended::rate_limited_error(
                bucket.remaining_seconds(window, now).unwrap_or(1),
            ));
        }
        if confirmation {
            return Ok(());
        }
        let mailbox = state
            .signup_mailboxes
            .bump(signup_inbox(local, domain), window, now);
        if mailbox.failures > SIGNUP_MAILBOX_LIMIT {
            return Err(crate::access::ended::rate_limited_error(
                mailbox.remaining_seconds(window, now).unwrap_or(1),
            ));
        }
        Ok(())
    }

    pub(crate) fn admit_platform(&self, source: IpAddr) -> Result<(), crate::AppError> {
        let now = (self.clock)();
        let window = Duration::from_secs(60);
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let bucket = state.platform.bump(canonical_ip(source), window, now);
        if bucket.failures == 61 {
            tracing::warn!(%source, attempts = bucket.failures, window_seconds = 60,
                "Platform request limit reached");
        }
        if bucket.failures > 60 {
            return Err(crate::access::ended::rate_limited_error(
                bucket.remaining_seconds(window, now).unwrap_or(1),
            ));
        }
        Ok(())
    }

    /// One refusal warning per source window. The first 429 summarizes exhaustion
    /// separately. Later refusals do not allocate another bucket or write to storage.
    pub(crate) fn note_platform_refusal(&self, source: IpAddr) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(bucket) = state.platform.buckets.get_mut(&canonical_ip(source))
            && !bucket.activity_recorded
        {
            bucket.activity_recorded = true;
            tracing::warn!(%source, window_seconds=60,"Platform authentication refused");
        }
    }

    pub fn admit_saml(
        &self,
        endpoint: SamlEndpoint,
        source: IpAddr,
    ) -> Result<(), crate::AppError> {
        let now = (self.clock)();
        let window = Duration::from_secs(self.settings.source_window_seconds);
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let table = match endpoint {
            SamlEndpoint::Start => &mut state.saml_starts,
            SamlEndpoint::Callback => &mut state.saml_callbacks,
        };
        let bucket = table.bump(canonical_ip(source), window, now);
        if bucket.failures > self.settings.source_max_attempts {
            return Err(crate::access::ended::rate_limited_error(
                bucket.remaining_seconds(window, now).unwrap_or(1),
            ));
        }
        Ok(())
    }

    /// Returns `Some(retry_after_seconds)` when `source` has reached the per-source failed-attempt
    /// limit within its active window.
    pub fn check_source(&self, source: IpAddr) -> Option<u64> {
        let now = (self.clock)();
        let window = Duration::from_secs(self.settings.source_window_seconds);
        let source = canonical_ip(source);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.sources.prune_expired(window, now);
        let bucket = *state.sources.buckets.get(&source)?;
        bucket
            .remaining_seconds(window, now)
            .filter(|_| bucket.failures >= self.settings.source_max_attempts)
    }

    /// Returns `Some(retry_after_seconds)` when `target` has reached the per-member failed-attempt
    /// limit within its active window.
    pub fn check_member(&self, target: &MemberTarget) -> Option<u64> {
        let now = (self.clock)();
        let window = Duration::from_secs(self.settings.member_window_seconds);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.members.prune_expired(window, now);
        let bucket = *state.members.buckets.get(target)?;
        bucket
            .remaining_seconds(window, now)
            .filter(|_| bucket.failures >= self.settings.member_max_attempts)
    }

    /// Records one failed sign-in attempt against `source` and, when identified, `target`.
    /// Returns at most ONE [`ThrottledSummary`] when a bucket first reaches its threshold in the
    /// active window; subsequent attempts during the same window emit no duplicate summary.
    pub fn record_failure(
        &self,
        source: IpAddr,
        target: Option<&MemberTarget>,
    ) -> Option<ThrottledSummary> {
        let now = (self.clock)();
        let source_window = Duration::from_secs(self.settings.source_window_seconds);
        let member_window = Duration::from_secs(self.settings.member_window_seconds);
        let source = canonical_ip(source);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let (source_failures, source_tripped) = {
            let bucket = state.sources.bump(source, source_window, now);
            let tripped =
                bucket.failures >= self.settings.source_max_attempts && !bucket.activity_recorded;
            (bucket.failures, tripped)
        };

        let (member_failures, member_tripped) = if let Some(member_target) = target {
            let bucket = state
                .members
                .bump(member_target.clone(), member_window, now);
            let tripped =
                bucket.failures >= self.settings.member_max_attempts && !bucket.activity_recorded;
            (bucket.failures, tripped)
        } else {
            state.members.prune_expired(member_window, now);
            (0, false)
        };

        if member_tripped {
            if let Some(member_target) = target
                && let Some(bucket) = state.members.buckets.get_mut(member_target)
            {
                bucket.activity_recorded = true;
            }
            let source_fallback = if source_tripped {
                if let Some(bucket) = state.sources.buckets.get_mut(&source) {
                    bucket.activity_recorded = true;
                }
                Some(SourceThrottleFallback {
                    attempts: source_failures,
                    window_seconds: self.settings.source_window_seconds,
                })
            } else {
                None
            };
            return Some(ThrottledSummary {
                scope: ThrottleScope::Member,
                attempts: member_failures,
                window_seconds: self.settings.member_window_seconds,
                source,
                target: target.cloned(),
                source_fallback,
            });
        }

        if source_tripped {
            if let Some(bucket) = state.sources.buckets.get_mut(&source) {
                bucket.activity_recorded = true;
            }
            return Some(ThrottledSummary {
                scope: ThrottleScope::Source,
                attempts: source_failures,
                window_seconds: self.settings.source_window_seconds,
                source,
                target: target.cloned(),
                source_fallback: None,
            });
        }

        None
    }

    /// Clears the member's failure counter after a valid sign-in for that member. The per-source
    /// IP counter is intentionally NOT cleared so an attacker holding one low-privilege code
    /// cannot reset the source limit while brute-forcing other members' codes.
    pub fn clear_member(&self, target: &MemberTarget) {
        let now = (self.clock)();
        let window = Duration::from_secs(self.settings.member_window_seconds);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.members.prune_expired(window, now);
        state.members.buckets.remove(target);
    }
}

fn resolve_source_ip(
    peer: Option<SocketAddr>,
    headers: &HeaderMap,
    trusted_proxies: &[IpNetwork],
) -> IpAddr {
    let peer_ip = peer
        .map(|addr| canonical_ip(addr.ip()))
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    if trusted_proxies.is_empty() || !is_trusted(peer_ip, trusted_proxies) {
        return peer_ip;
    }
    let mut hops = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        let Ok(raw) = value.to_str() else {
            return peer_ip;
        };
        for part in raw.split(',') {
            let candidate = part.trim();
            if candidate.is_empty() {
                return peer_ip;
            }
            let Ok(ip) = candidate.parse::<IpAddr>() else {
                return peer_ip;
            };
            hops.push(canonical_ip(ip));
        }
    }
    for ip in hops.into_iter().rev() {
        if !is_trusted(ip, trusted_proxies) {
            return ip;
        }
    }
    peer_ip
}

fn is_trusted(ip: IpAddr, trusted_proxies: &[IpNetwork]) -> bool {
    trusted_proxies.iter().any(|network| network.contains(ip))
}

/// Records one summarized `'sign_in_throttled'` Activity event in `access_events` and emits a
/// structured warning log without logging or storing raw access codes or secrets.
pub async fn record_throttled_event(state: &crate::AppState, summary: &ThrottledSummary) {
    tracing::warn!(
        scope = summary.scope.as_str(),
        attempts = summary.attempts,
        window_seconds = summary.window_seconds,
        source = %summary.source,
        workspace = summary
            .target
            .as_ref()
            .map(|target| target.workspace_id.as_str())
            .unwrap_or(""),
        member = summary
            .target
            .as_ref()
            .map(|target| target.member_id.as_str())
            .unwrap_or(SYSTEM_MEMBER_ID),
        "Sign-in attempts throttled"
    );
    if persist_throttled_event(&state.pool, summary, state.access.multi_workspace)
        .await
        .is_err()
    {
        tracing::error!(
            scope = summary.scope.as_str(),
            "A sign-in throttling event could not be recorded in Activity"
        );
    }
}

async fn persist_throttled_event(
    pool: &PgPool,
    summary: &ThrottledSummary,
    multi_workspace: bool,
) -> Result<(), sqlx::Error> {
    let attempts = i32::try_from(summary.attempts).unwrap_or(i32::MAX);
    let window_seconds = i32::try_from(summary.window_seconds).unwrap_or(i32::MAX);
    let source = summary.source.to_string();

    // A source burst spans companies. A claimed member on the last attempt cannot
    // choose which company sees the shared address and attempt count.
    if multi_workspace && summary.scope == ThrottleScope::Source {
        return Ok(());
    }
    if let Some(target) = &summary.target {
        let inserted = sqlx::query(
            "INSERT INTO access_events (
                 workspace_id, member_id, kind,
                 sign_in_throttle_scope, sign_in_throttle_attempts,
                 sign_in_throttle_window_seconds, sign_in_throttle_source
             )
             SELECT workspace_id, member_id, $3, $4, $5, $6, $7
             FROM workspace_members
             WHERE workspace_id = $1
               AND member_id = $2
               AND workspace_id NOT IN ($8, $9)",
        )
        .bind(&target.workspace_id)
        .bind(&target.member_id)
        .bind(THROTTLED_EVENT_KIND)
        .bind(summary.scope.as_str())
        .bind(attempts)
        .bind(window_seconds)
        .bind(&source)
        .bind(DEMO_WORKSPACE)
        .bind(EXAMPLE_WORKSPACE)
        .execute(pool)
        .await?;
        if inserted.rows_affected() > 0 {
            return Ok(());
        }
    }

    // Unattributed bursts belong only in the deployment log on a shared installation.
    if multi_workspace {
        return Ok(());
    }
    let (fallback_attempts, fallback_window_seconds) = match summary.scope {
        ThrottleScope::Source => (attempts, window_seconds),
        ThrottleScope::Member => {
            let Some(fallback) = summary.source_fallback else {
                return Ok(());
            };
            (
                i32::try_from(fallback.attempts).unwrap_or(i32::MAX),
                i32::try_from(fallback.window_seconds).unwrap_or(i32::MAX),
            )
        }
    };

    // Per-source burst with no known valid private workspace member: attribute to the single
    // active private workspace when there is one, otherwise fall back to 'default' (verified
    // against workspaces so the FK never fails).
    let Some(workspace_id) = resolve_source_event_workspace(pool).await? else {
        return Ok(());
    };
    sqlx::query(
        "INSERT INTO access_events (
             workspace_id, member_id, kind,
             sign_in_throttle_scope, sign_in_throttle_attempts,
             sign_in_throttle_window_seconds, sign_in_throttle_source
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(workspace_id)
    .bind(SYSTEM_MEMBER_ID)
    .bind(THROTTLED_EVENT_KIND)
    .bind(ThrottleScope::Source.as_str())
    .bind(fallback_attempts)
    .bind(fallback_window_seconds)
    .bind(&source)
    .execute(pool)
    .await?;
    Ok(())
}

async fn resolve_source_event_workspace(pool: &PgPool) -> Result<Option<String>, sqlx::Error> {
    let active: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT workspace_id
         FROM workspace_members
         WHERE workspace_id NOT IN ($1, $2)
         ORDER BY workspace_id
         LIMIT 2",
    )
    .bind(DEMO_WORKSPACE)
    .bind(EXAMPLE_WORKSPACE)
    .fetch_all(pool)
    .await?;
    if active.len() == 1 {
        return Ok(active.into_iter().next());
    }
    if let Some(default_id) =
        sqlx::query_scalar::<_, String>("SELECT id FROM workspaces WHERE id = 'default'")
            .fetch_optional(pool)
            .await?
    {
        return Ok(Some(default_id));
    }
    sqlx::query_scalar::<_, String>(
        "SELECT id FROM workspaces
         WHERE id NOT IN ($1, $2)
         ORDER BY id
         LIMIT 1",
    )
    .bind(DEMO_WORKSPACE)
    .bind(EXAMPLE_WORKSPACE)
    .fetch_optional(pool)
    .await
}

/// Deterministic controllable clock for tests so window expiry needs no real sleeping.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
pub struct ManualClock {
    now: Arc<Mutex<Instant>>,
}

#[cfg(any(test, feature = "test-support"))]
impl Default for ManualClock {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl ManualClock {
    pub fn new() -> Self {
        Self {
            now: Arc::new(Mutex::new(Instant::now())),
        }
    }

    pub fn clock(&self) -> Clock {
        let now = Arc::clone(&self.now);
        Arc::new(move || *now.lock().unwrap_or_else(|poisoned| poisoned.into_inner()))
    }

    pub fn advance(&self, delta: Duration) {
        let mut guard = self
            .now
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard += delta;
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use axum::http::HeaderValue;

    use super::*;

    fn headers_with_xff(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append("x-forwarded-for", HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn defaults_match_published_standards_and_env_overrides_validate() {
        let unset = |_: &str| None;
        let defaults = configure_from(&unset).unwrap();
        assert_eq!(defaults.source_max_attempts, 100);
        assert_eq!(defaults.source_window_seconds, 1800);
        assert_eq!(defaults.member_max_attempts, 10);
        assert_eq!(defaults.member_window_seconds, 1800);
        assert!(defaults.trusted_proxies.is_empty());

        let custom = |key: &str| match key {
            SOURCE_MAX_ATTEMPTS_SETTING => Some("25".to_owned()),
            SOURCE_WINDOW_SECONDS_SETTING => Some("120".to_owned()),
            MEMBER_MAX_ATTEMPTS_SETTING => Some("4".to_owned()),
            MEMBER_WINDOW_SECONDS_SETTING => Some("300".to_owned()),
            TRUSTED_PROXY_IPS_SETTING => {
                Some("127.0.0.1, 172.16.0.0/12, ::1, 2001:db8::/32".to_owned())
            }
            _ => None,
        };
        let parsed = configure_from(&custom).unwrap();
        assert_eq!(parsed.source_max_attempts, 25);
        assert_eq!(parsed.source_window_seconds, 120);
        assert_eq!(parsed.member_max_attempts, 4);
        assert_eq!(parsed.member_window_seconds, 300);
        assert_eq!(parsed.trusted_proxies.len(), 4);

        for key in [
            SOURCE_MAX_ATTEMPTS_SETTING,
            SOURCE_WINDOW_SECONDS_SETTING,
            MEMBER_MAX_ATTEMPTS_SETTING,
            MEMBER_WINDOW_SECONDS_SETTING,
        ] {
            for bad in ["0", "-5", "abc", "2147483648"] {
                let lookup = |k: &str| (k == key).then(|| bad.to_owned());
                assert!(configure_from(&lookup).is_err(), "{key}={bad} must fail");
            }
        }
        for bad_proxy in [
            "not-an-ip",
            "127.0.0.1,",
            "10.0.0.1/33",
            "::1/129",
            "10.0.0.1/8/8",
        ] {
            let lookup = |k: &str| (k == TRUSTED_PROXY_IPS_SETTING).then(|| bad_proxy.to_owned());
            assert!(
                configure_from(&lookup).is_err(),
                "trusted proxy {bad_proxy:?} must fail"
            );
        }
    }

    #[test]
    fn x_forwarded_for_is_ignored_unless_peer_is_a_trusted_proxy() {
        let untrusted_peer = SocketAddr::from(([203, 0, 113, 10], 43210));
        let spoofed = headers_with_xff(&["198.51.100.5"]);

        // Default (no trusted proxies): ignores X-Forwarded-For completely.
        assert_eq!(
            resolve_source_ip(Some(untrusted_peer), &spoofed, &[]),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))
        );

        let proxies = vec![
            IpNetwork::parse("172.16.0.0/12").unwrap(),
            IpNetwork::parse("127.0.0.1").unwrap(),
        ];

        // Direct untrusted peer cannot spoof X-Forwarded-For even when proxies are configured.
        assert_eq!(
            resolve_source_ip(Some(untrusted_peer), &spoofed, &proxies),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))
        );

        // Trusted proxy peer: takes rightmost untrusted IP, ignoring client-spoofed leftmost IP.
        let proxy_peer = SocketAddr::from(([172, 18, 0, 3], 55000));
        let chained = headers_with_xff(&["192.0.2.99, 198.51.100.42, 127.0.0.1"]);
        assert_eq!(
            resolve_source_ip(Some(proxy_peer), &chained, &proxies),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))
        );

        // IPv4-mapped IPv6 peer matches IPv4 trusted CIDR.
        let mapped_proxy = SocketAddr::from(("::ffff:172.18.0.3".parse::<Ipv6Addr>().unwrap(), 80));
        assert_eq!(
            resolve_source_ip(
                Some(mapped_proxy),
                &headers_with_xff(&["::ffff:198.51.100.7"]),
                &proxies
            ),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))
        );

        // Malformed X-Forwarded-For falls back to peer IP.
        assert_eq!(
            resolve_source_ip(Some(proxy_peer), &headers_with_xff(&["garbage"]), &proxies),
            IpAddr::V4(Ipv4Addr::new(172, 18, 0, 3))
        );
    }

    #[test]
    fn per_source_throttles_emits_one_summary_and_recovers_after_window() {
        let clock = ManualClock::new();
        let throttle = SignInThrottle::with_clock(
            Settings {
                source_max_attempts: 3,
                source_window_seconds: 60,
                member_max_attempts: 10,
                member_window_seconds: 60,
                trusted_proxies: Vec::new(),
            },
            clock.clock(),
        );
        let source = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20));
        let other = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 21));

        assert!(throttle.check_source(source).is_none());
        assert!(throttle.record_failure(source, None).is_none());
        assert!(throttle.record_failure(source, None).is_none());
        assert!(throttle.check_source(source).is_none());

        let summary = throttle
            .record_failure(source, None)
            .expect("third failure trips source throttle");
        assert_eq!(summary.scope, ThrottleScope::Source);
        assert_eq!(summary.attempts, 3);
        assert_eq!(summary.window_seconds, 60);
        assert_eq!(summary.source, source);
        assert!(summary.target.is_none());

        // Subsequent checks return Retry-After, other IPs remain unaffected, and extra failures
        // in the same window emit no duplicate summary.
        let retry_after = throttle.check_source(source).expect("source is throttled");
        assert!((1..=60).contains(&retry_after));
        assert!(throttle.check_source(other).is_none());
        assert!(throttle.record_failure(source, None).is_none());

        clock.advance(Duration::from_secs(30));
        let remaining = throttle.check_source(source).expect("still inside window");
        assert!((1..=30).contains(&remaining));

        // Window expires: attempts are allowed again and a fresh burst gets one summary.
        clock.advance(Duration::from_secs(30));
        assert!(throttle.check_source(source).is_none());
        assert!(throttle.record_failure(source, None).is_none());

        for confirmation in [false, true] {
            for n in 0..SIGNUP_DOMAIN_LIMIT {
                throttle
                    .admit_signup_email(source, &format!("person{n}@example.org"), confirmation)
                    .unwrap();
            }
            assert!(
                throttle
                    .admit_signup_email(source, "new@EXAMPLE.ORG", confirmation)
                    .is_err()
            );
            throttle
                .admit_signup_email(other, "new@example.org", confirmation)
                .unwrap();
        }
        for address in [
            "v.ictim+one@gmail.com",
            "victim+two@googlemail.com",
            "Victim@gmail.com",
        ] {
            throttle.admit_signup_email(source, address, false).unwrap();
        }
        assert!(
            throttle
                .admit_signup_email(other, "victim+other@gmail.com", false)
                .is_err()
        );
        for n in 0..SIGNUP_SOURCE_LIMIT {
            let ip = format!("2001:db8:1:1::{n}").parse().unwrap();
            throttle.admit_signup_source(ip, false).unwrap();
        }
        assert!(
            throttle
                .admit_signup_source("2001:db8:1:1::ff".parse().unwrap(), false)
                .is_err()
        );
        throttle
            .admit_signup_source("2001:db8:1:2::ff".parse().unwrap(), false)
            .unwrap();
        clock.advance(SIGNUP_WINDOW);
        throttle
            .admit_signup_email(source, "victim@gmail.com", false)
            .unwrap();
        throttle
            .admit_signup_email(source, "new@example.org", false)
            .unwrap();
    }

    #[test]
    fn per_member_throttles_across_sources_dedupes_simultaneous_trip_and_preserves_source_limit() {
        let clock = ManualClock::new();
        let throttle = SignInThrottle::with_clock(
            Settings {
                source_max_attempts: 5,
                source_window_seconds: 120,
                member_max_attempts: 3,
                member_window_seconds: 90,
                trusted_proxies: Vec::new(),
            },
            clock.clock(),
        );
        let alice = MemberTarget {
            workspace_id: "acme".to_owned(),
            member_id: "alice".to_owned(),
        };
        let bob = MemberTarget {
            workspace_id: "acme".to_owned(),
            member_id: "bob".to_owned(),
        };
        let ips = [
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3)),
        ];

        assert!(throttle.record_failure(ips[0], Some(&alice)).is_none());
        assert!(throttle.record_failure(ips[1], Some(&alice)).is_none());
        let summary = throttle
            .record_failure(ips[2], Some(&alice))
            .expect("third failure across IPs trips member throttle");
        assert_eq!(summary.scope, ThrottleScope::Member);
        assert_eq!(summary.attempts, 3);
        assert_eq!(summary.window_seconds, 90);
        assert_eq!(summary.target.as_ref(), Some(&alice));
        assert!(summary.source_fallback.is_none());

        assert!(throttle.check_member(&alice).is_some());
        assert!(throttle.check_member(&bob).is_none());
        // None of the three IPs hit the source limit (5).
        for ip in ips {
            assert!(throttle.check_source(ip).is_none());
        }

        // Clearing Alice after a valid sign-in resets Alice's counter, NOT ips[0]'s source counter.
        throttle.clear_member(&alice);
        assert!(throttle.check_member(&alice).is_none());
        // ips[0] already had 1 failure; 4 more reach source limit 5 (not 5 more).
        for _ in 0..3 {
            assert!(throttle.record_failure(ips[0], None).is_none());
        }
        let source_summary = throttle
            .record_failure(ips[0], None)
            .expect("source counter was preserved across member clear");
        assert_eq!(source_summary.scope, ThrottleScope::Source);
        assert_eq!(source_summary.attempts, 5);
        assert!(source_summary.source_fallback.is_none());

        // When both limits equal 2 and trip on the exact same attempt, only ONE summary fires,
        // carrying the source fallback details if the targeted member insert writes no row.
        let both = SignInThrottle::with_clock(
            Settings {
                source_max_attempts: 2,
                source_window_seconds: 60,
                member_max_attempts: 2,
                member_window_seconds: 60,
                trusted_proxies: Vec::new(),
            },
            clock.clock(),
        );
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50));
        assert!(both.record_failure(ip, Some(&bob)).is_none());
        let first = both
            .record_failure(ip, Some(&bob))
            .expect("simultaneous trip emits one summary");
        assert_eq!(first.scope, ThrottleScope::Member);
        assert_eq!(
            first.source_fallback,
            Some(SourceThrottleFallback {
                attempts: 2,
                window_seconds: 60,
            })
        );
        assert!(both.record_failure(ip, Some(&bob)).is_none());
        assert!(both.record_failure(ip, None).is_none());
    }

    #[test]
    fn expired_entries_are_pruned_on_check_and_record() {
        let clock = ManualClock::new();
        let throttle = SignInThrottle::with_clock(
            Settings {
                source_max_attempts: 3,
                source_window_seconds: 60,
                member_max_attempts: 3,
                member_window_seconds: 60,
                trusted_proxies: Vec::new(),
            },
            clock.clock(),
        );
        let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let ip3 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3));
        let ip4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4));
        let probe_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
        let alice = MemberTarget {
            workspace_id: "acme".to_owned(),
            member_id: "alice".to_owned(),
        };
        let bob = MemberTarget {
            workspace_id: "acme".to_owned(),
            member_id: "bob".to_owned(),
        };
        let carol = MemberTarget {
            workspace_id: "acme".to_owned(),
            member_id: "carol".to_owned(),
        };
        let dave = MemberTarget {
            workspace_id: "acme".to_owned(),
            member_id: "dave".to_owned(),
        };
        let probe_member = MemberTarget {
            workspace_id: "acme".to_owned(),
            member_id: "nobody".to_owned(),
        };

        throttle.record_failure(ip1, Some(&alice));
        throttle.record_failure(ip2, Some(&bob));
        clock.advance(Duration::from_secs(30));
        throttle.record_failure(ip3, Some(&carol));

        {
            let state = throttle.state.lock().unwrap();
            assert_eq!(state.sources.len(), 3);
            assert_eq!(state.members.len(), 3);
        }

        // Advance to t=60s: ip1/alice and ip2/bob have expired, while ip3/carol remain live.
        clock.advance(Duration::from_secs(30));
        assert!(throttle.check_source(probe_ip).is_none());
        {
            let state = throttle.state.lock().unwrap();
            assert_eq!(state.sources.len(), 1);
            assert!(state.sources.contains_key(&ip3));
            assert!(!state.sources.contains_key(&ip1));
            assert!(!state.sources.contains_key(&ip2));
        }

        assert!(throttle.check_member(&probe_member).is_none());
        {
            let state = throttle.state.lock().unwrap();
            assert_eq!(state.members.len(), 1);
            assert!(state.members.contains_key(&carol));
            assert!(!state.members.contains_key(&alice));
            assert!(!state.members.contains_key(&bob));
        }

        // Advance to t=90s: ip3/carol have expired; record_failure prunes both maps.
        clock.advance(Duration::from_secs(30));
        throttle.record_failure(ip4, None);
        {
            let state = throttle.state.lock().unwrap();
            assert_eq!(state.sources.len(), 1);
            assert!(state.sources.contains_key(&ip4));
            assert!(!state.sources.contains_key(&ip3));
            assert_eq!(state.members.len(), 0);
        }

        // Advance to t=150s: ip4 has expired; recording a new source and member leaves only them.
        clock.advance(Duration::from_secs(60));
        throttle.record_failure(ip1, Some(&dave));
        {
            let state = throttle.state.lock().unwrap();
            assert_eq!(state.sources.len(), 1);
            assert!(state.sources.contains_key(&ip1));
            assert!(!state.sources.contains_key(&ip4));
            assert_eq!(state.members.len(), 1);
            assert!(state.members.contains_key(&dave));
        }
    }

    #[test]
    fn flood_of_distinct_sources_and_targets_never_evicts_live_buckets() {
        let clock = ManualClock::new();
        let throttle = SignInThrottle::with_clock(
            Settings {
                source_max_attempts: 10,
                source_window_seconds: 1800,
                member_max_attempts: 10,
                member_window_seconds: 1800,
                trusted_proxies: Vec::new(),
            },
            clock.clock(),
        );
        let attacker_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let fresh_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));
        let alice = MemberTarget {
            workspace_id: "acme".to_owned(),
            member_id: "alice".to_owned(),
        };

        for _ in 0..9 {
            assert!(throttle.record_failure(attacker_ip, Some(&alice)).is_none());
        }
        assert!(throttle.check_source(attacker_ip).is_none());
        assert!(throttle.check_member(&alice).is_none());

        // Advance slightly so attacker_ip and alice are strictly the oldest live entries, then
        // flood with more than 16,384 distinct sources and member targets inside the same window.
        clock.advance(Duration::from_secs(1));
        for index in 0..16_500u32 {
            let flood_ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32 + index));
            let flood_member = MemberTarget {
                workspace_id: "acme".to_owned(),
                member_id: format!("flood-{index}"),
            };
            assert!(
                throttle
                    .record_failure(flood_ip, Some(&flood_member))
                    .is_none()
            );
        }

        // Neither Alice's live failure count nor attacker_ip's live failure count was evicted.
        let member_summary = throttle
            .record_failure(fresh_ip, Some(&alice))
            .expect("10th attempt must still trip member throttle after flood");
        assert_eq!(member_summary.scope, ThrottleScope::Member);
        assert_eq!(member_summary.attempts, 10);
        assert!(throttle.check_member(&alice).is_some());

        let source_summary = throttle
            .record_failure(attacker_ip, None)
            .expect("10th attempt must still trip source throttle after flood");
        assert_eq!(source_summary.scope, ThrottleScope::Source);
        assert_eq!(source_summary.attempts, 10);
        assert!(throttle.check_source(attacker_ip).is_some());

        // Once the window expires, checking prunes all expired entries.
        clock.advance(Duration::from_secs(1800));
        assert!(throttle.check_source(attacker_ip).is_none());
        assert!(throttle.check_member(&alice).is_none());
        let state = throttle.state.lock().unwrap();
        assert_eq!(state.sources.len(), 0);
        assert_eq!(state.members.len(), 0);
    }
}
