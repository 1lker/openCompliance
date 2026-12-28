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
/// Allow short bursts of public policy reads independently of sign-up traffic.
const ACK_READ_LIMIT: u32 = 60;
const ACK_READ_WINDOW: Duration = Duration::from_secs(60);
/// Acceptance writes need a tighter, longer-lived budget than document views.
const ACK_WRITE_LIMIT: u32 = 20;
const ACK_WRITE_WINDOW: Duration = Duration::from_secs(15 * 60);
const SIGNUP_DOMAIN_LIMIT: u32 = 20;
const SIGNUP_MAILBOX_LIMIT: u32 = 3;
const SIGNUP_IPV6_PREFIX: u32 = 64;
/// Password reset links one address may ask for in a window, and how many one member is sent
/// in that window and in a day.
const RESET_WINDOW: Duration = Duration::from_secs(15 * 60);
const RESET_SOURCE_LIMIT: u32 = 8;
const RESET_MEMBER_LIMIT: u32 = 3;
const RESET_DAY: Duration = Duration::from_secs(24 * 60 * 60);
const RESET_MEMBER_DAY_LIMIT: u32 = 10;
/// Sign-ins one address may start at a connected provider in a window. Starting one proves
/// nothing and costs a kept row, so it is counted for itself, apart from wrong passwords.
/// A whole office behind one address signs in through it, so the number is generous: it stops
/// one address from starting sign-ins without end, not people from signing in.
const PROVIDER_START_LIMIT: u32 = 300;

const FORM_HOUR: Duration = Duration::from_secs(60 * 60);
const FORM_DAY: Duration = Duration::from_secs(24 * 60 * 60);
/// Most visitors of public forms counted at once in each window. The oldest count goes first, and
/// the workspace's own limit still holds.
const MAX_FORM_VISITORS: usize = 65_536;

/// How often one address may send one public form of a workspace.
#[derive(Clone, Copy, Debug)]
pub struct FormShare {
    pub per_hour: u32,
    pub per_day: u32,
}

/// The address (an IPv6 /64 is one), the workspace and the form.
type FormVisitor = (IpAddr, String, &'static str);

/// Prefix grouping applies to registration and to asking for password reset links. Preserve
/// IPv4-mapped address handling.
fn signup_source(source: IpAddr) -> IpAddr {
    match canonical_ip(source) {
        IpAddr::V6(ip) => {
            IpAddr::V6((u128::from(ip) & (u128::MAX << (128 - SIGNUP_IPV6_PREFIX))).into())
        }
        v4 => v4,
    }
}

/// The address a count that is kept per address goes under: an IPv6 address stands for its /64,
/// which is what one subscriber is given, so one subscriber is one address.
pub fn counted_source(source: IpAddr) -> IpAddr {
    signup_source(source)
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

    /// Forgets the oldest buckets until a new `key` fits within [`MAX_FORM_VISITORS`].
    fn make_room(&mut self, key: &K, window: Duration, now: Instant) {
        self.prune_expired(window, now);
        while self.buckets.len() >= MAX_FORM_VISITORS && !self.buckets.contains_key(key) {
            let Some((_, oldest)) = self.expiry.pop_front() else {
                break;
            };
            self.buckets.remove(&oldest);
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
    acknowledgement_reads: BucketTable<IpAddr>,
    acknowledgement_writes: BucketTable<IpAddr>,
    reset_sources: BucketTable<IpAddr>,
    reset_members: BucketTable<MemberTarget>,
    reset_member_days: BucketTable<MemberTarget>,
    provider_sources: BucketTable<IpAddr>,
    saml_starts: BucketTable<IpAddr>,
    saml_callbacks: BucketTable<IpAddr>,
    form_hours: BucketTable<FormVisitor>,
    form_days: BucketTable<FormVisitor>,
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

    /// The address a sign-in started at a provider is counted under, or `None` when it cannot be
    /// told. Any address that is not public may be a proxy, a load balancer or a container network
    /// everybody comes through, and a whole company must not share one limit.
    pub fn provider_start_source(&self, peer: PeerAddr, headers: &HeaderMap) -> Option<IpAddr> {
        Some(self.source_ip(peer, headers)).filter(|ip| !crate::net_guard::is_non_public_ip(*ip))
    }

    /// The address a visitor's own share of a public form is counted under, or `None` when it
    /// cannot be told. Only a public address can be a visitor's: any other one is a proxy's, and
    /// people who share a proxy must never share one small limit.
    ///
    /// A public peer that is no known proxy is the visitor. Anything else is a proxy, listed in
    /// `OPEN_COMPLIANCE_TRUSTED_PROXY_IPS` or not, so `X-Forwarded-For` is read from its end, where
    /// the nearest proxy wrote, past every known proxy. What a visitor put in front is never
    /// reached. The address only ever narrows a shared limit to one visitor: use
    /// [`Self::source_ip`] for anything that a forged address could open.
    pub fn visitor_source(&self, peer: PeerAddr, headers: &HeaderMap) -> Option<IpAddr> {
        let proxies = &self.settings.trusted_proxies;
        let public = |ip: IpAddr| !crate::net_guard::is_non_public_ip(ip);
        let peer_ip = canonical_ip(peer.0?.ip());
        if public(peer_ip) && !is_trusted(peer_ip, proxies) {
            return Some(peer_ip);
        }
        for value in headers.get_all("x-forwarded-for").iter().rev() {
            for hop in value.to_str().ok()?.rsplit(',') {
                let ip = canonical_ip(hop.trim().parse().ok()?);
                if !is_trusted(ip, proxies) {
                    return Some(ip).filter(|ip| public(*ip));
                }
            }
        }
        None
    }

    /// Counts one public form sent from `source` and refuses it once that address has had its
    /// share for the hour or the day. One refused for the hour is not counted against the day.
    pub fn admit_public_form(
        &self,
        source: IpAddr,
        workspace: &str,
        form: &'static str,
        share: FormShare,
    ) -> Result<(), crate::AppError> {
        let now = (self.clock)();
        let key = (counted_source(source), workspace.to_owned(), form);
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.form_hours.make_room(&key, FORM_HOUR, now);
        let hour = state.form_hours.bump(key.clone(), FORM_HOUR, now);
        if hour.failures > share.per_hour {
            return Err(crate::access::ended::rate_limited_error(
                hour.remaining_seconds(FORM_HOUR, now).unwrap_or(1),
            ));
        }
        state.form_days.make_room(&key, FORM_DAY, now);
        let day = state.form_days.bump(key, FORM_DAY, now);
        if day.failures > share.per_day {
            return Err(crate::access::ended::rate_limited_error(
                day.remaining_seconds(FORM_DAY, now).unwrap_or(1),
            ));
        }
        Ok(())
    }

    /// Refuses `source` once it has had its share, as [`Self::admit_public_form`] does, but counts
    /// nothing: for work that waits before it is counted.
    pub fn check_public_form(
        &self,
        source: IpAddr,
        workspace: &str,
        form: &'static str,
        share: FormShare,
    ) -> Result<(), crate::AppError> {
        let now = (self.clock)();
        let key = (counted_source(source), workspace.to_owned(), form);
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        for (counted, window, limit) in [
            (&state.form_hours, FORM_HOUR, share.per_hour),
            (&state.form_days, FORM_DAY, share.per_day),
        ] {
            if let Some(bucket) = counted.buckets.get(&key)
                && bucket.failures >= limit
                && let Some(seconds) = bucket.remaining_seconds(window, now)
            {
                return Err(crate::access::ended::rate_limited_error(seconds));
            }
        }
        Ok(())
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

    /// The public policy-read and confirmation budgets are independent of sign-up
    /// and of one another. Opening a policy never consumes an acceptance attempt.
    pub fn admit_acknowledgement(
        &self,
        source: IpAddr,
        write: bool,
    ) -> Result<(), crate::AppError> {
        let now = (self.clock)();
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let (table, window, limit) = if write {
            (
                &mut state.acknowledgement_writes,
                ACK_WRITE_WINDOW,
                ACK_WRITE_LIMIT,
            )
        } else {
            (
                &mut state.acknowledgement_reads,
                ACK_READ_WINDOW,
                ACK_READ_LIMIT,
            )
        };
        let bucket = table.bump(signup_source(source), window, now);
        if bucket.failures > limit {
            return Err(crate::access::ended::rate_limited_error(
                bucket.remaining_seconds(window, now).unwrap_or(1),
            ));
        }
        Ok(())
    }

    /// Counts one request for a password reset link, and refuses it once the address that asks
    /// has had its share for the window. Counted before anything is read, and the same whether a
    /// member has the email or not, so the refusal says nothing about who is a member.
    pub fn admit_password_reset(&self, source: IpAddr) -> Result<(), crate::AppError> {
        let now = (self.clock)();
        let window = RESET_WINDOW;
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let bucket = state.reset_sources.bump(signup_source(source), window, now);
        if bucket.failures > RESET_SOURCE_LIMIT {
            return Err(crate::access::ended::rate_limited_error(
                bucket.remaining_seconds(window, now).unwrap_or(1),
            ));
        }
        Ok(())
    }

    /// Counts one sign-in started at a connected provider, and refuses it once the address that
    /// asks has had its share for the window (an IPv6 /64 counts as one address).
    pub fn admit_provider_start(&self, source: IpAddr) -> Result<(), crate::AppError> {
        let now = (self.clock)();
        let window = RESET_WINDOW;
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let bucket = state
            .provider_sources
            .bump(signup_source(source), window, now);
        if bucket.failures > PROVIDER_START_LIMIT {
            return Err(crate::access::ended::rate_limited_error(
                bucket.remaining_seconds(window, now).unwrap_or(1),
            ));
        }
        Ok(())
    }

    /// Counts one password reset link about to be made for `member`, and answers whether it may
    /// go: a member is sent a few in a quarter of an hour and in a day, whoever asks, so nobody
    /// fills their mailbox. Each window starts with its first link. Counted per member, not per
    /// email asked about, so what is kept is bounded by the members there are. The link is
    /// counted before it is kept and mailed, so one that fails on the way still uses its place.
    /// One refused for the quarter of an hour is not counted against the day.
    pub fn admit_password_reset_mail(&self, member: &MemberTarget) -> bool {
        let now = (self.clock)();
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state
            .reset_members
            .bump(member.clone(), RESET_WINDOW, now)
            .failures
            > RESET_MEMBER_LIMIT
        {
            return false;
        }
        state
            .reset_member_days
            .bump(member.clone(), RESET_DAY, now)
            .failures
            <= RESET_MEMBER_DAY_LIMIT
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
        let source = counted_source(source);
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
        self.check_within(target, self.settings.member_max_attempts)
    }

    /// Like [`Self::check_member`], for a count kept over all addresses together: it has as much
    /// room as one address has.
    pub fn check_everywhere(&self, target: &MemberTarget) -> Option<u64> {
        self.check_within(target, self.settings.source_max_attempts)
    }

    fn check_within(&self, target: &MemberTarget, limit: u32) -> Option<u64> {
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
            .filter(|_| bucket.failures >= limit)
    }

    /// Records one failure under a count kept over all addresses together, beside the one
    /// [`Self::record_failure`] records for the address. Answers once, when the limit is reached.
    pub fn record_failure_everywhere(
        &self,
        source: IpAddr,
        target: &MemberTarget,
    ) -> Option<ThrottledSummary> {
        let now = (self.clock)();
        let window = Duration::from_secs(self.settings.member_window_seconds);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let bucket = state.members.bump(target.clone(), window, now);
        if bucket.failures < self.settings.source_max_attempts || bucket.activity_recorded {
            return None;
        }
        bucket.activity_recorded = true;
        Some(ThrottledSummary {
            scope: ThrottleScope::Member,
            attempts: bucket.failures,
            window_seconds: self.settings.member_window_seconds,
            source: counted_source(source),
            target: Some(target.clone()),
            source_fallback: None,
        })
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
        let source = counted_source(source);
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
    // A visitor on the same network as the proxies, such as an office behind a wide trusted range,
    // is told apart by the last entry: the nearest proxy wrote it, never the visitor.
    let nearest = hops.last().copied().unwrap_or(peer_ip);
    hops.into_iter()
        .rev()
        .find(|ip| !is_trusted(*ip, trusted_proxies))
        .unwrap_or(nearest)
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

        // Visitors inside the trusted range count apart, by the entry the proxy wrote.
        assert_eq!(
            resolve_source_ip(
                Some(proxy_peer),
                &headers_with_xff(&["172.18.0.99, 172.18.0.50"]),
                &proxies
            ),
            IpAddr::V4(Ipv4Addr::new(172, 18, 0, 50))
        );

        // Malformed X-Forwarded-For falls back to peer IP.
        assert_eq!(
            resolve_source_ip(Some(proxy_peer), &headers_with_xff(&["garbage"]), &proxies),
            IpAddr::V4(Ipv4Addr::new(172, 18, 0, 3))
        );

        // A visitor's own share. A public caller is itself, whatever it claims. Behind a proxy,
        // listed or not, it is the last entry past the known proxies, never one the visitor put in
        // front. An entry that is no public address is an inner proxy's or an office network's, so
        // no address is told and nobody shares a small limit with strangers.
        let unknown = SignInThrottle::default();
        let known = SignInThrottle::new(Settings {
            trusted_proxies: [proxies, vec![IpNetwork::parse("9.9.9.0/24").unwrap()]].concat(),
            ..Settings::default()
        });
        let public_peer = SocketAddr::from(([8, 8, 8, 8], 43210));
        for (throttle, peer, header, visitor) in [
            (&unknown, public_peer, "1.1.1.1", Some("8.8.8.8")),
            (&unknown, proxy_peer, "1.1.1.1, 8.8.4.4", Some("8.8.4.4")),
            (&unknown, proxy_peer, "garbage, 8.8.4.4", Some("8.8.4.4")),
            (&unknown, proxy_peer, "8.8.4.4, 10.0.0.7", None),
            (&unknown, proxy_peer, "8.8.4.4, fd00::7", None),
            (&unknown, proxy_peer, "garbage", None),
            (&known, proxy_peer, "8.8.4.4, 172.18.0.9", Some("8.8.4.4")),
            (&known, proxy_peer, "garbage, 8.8.4.4", Some("8.8.4.4")),
            (&known, proxy_peer, "8.8.4.4, 9.9.9.9", Some("8.8.4.4")),
            (&known, proxy_peer, "8.8.4.4, 10.0.0.7", None),
            (&known, proxy_peer, "172.18.0.9", None),
            (
                &known,
                proxy_peer,
                "2606:4700:0:1::5",
                Some("2606:4700:0:1::5"),
            ),
        ] {
            assert_eq!(
                throttle
                    .visitor_source(PeerAddr(Some(peer)), &headers_with_xff(&[header]))
                    .map(|ip| ip.to_string())
                    .as_deref(),
                visitor,
                "{peer} {header}"
            );
        }
        assert_eq!(
            unknown.visitor_source(PeerAddr(Some(proxy_peer)), &headers_with_xff(&[])),
            None
        );

        // One subscriber's IPv6 /64 is one visitor, and each workspace and form counts alone.
        let share = FormShare {
            per_hour: 1,
            per_day: 9,
        };
        let sent = |address: &str, workspace: &str, form: &'static str| {
            unknown
                .admit_public_form(address.parse().unwrap(), workspace, form, share)
                .is_ok()
        };
        // Asking whether a visitor has a share left takes nothing from it.
        let left = |address: &str| {
            unknown
                .check_public_form(address.parse().unwrap(), "one", "privacy", share)
                .is_ok()
        };
        assert!(left("2606:4700:0:1::5") && left("2606:4700:0:1::5"));
        assert!(sent("2606:4700:0:1::5", "one", "privacy"));
        assert!(!left("2606:4700:0:1:ffff::9"));
        assert!(!sent("2606:4700:0:1:ffff::9", "one", "privacy"));
        assert!(sent("2606:4700:0:2::5", "one", "privacy"));
        assert!(sent("2606:4700:0:1::5", "two", "privacy"));
        assert!(sent("2606:4700:0:1::5", "one", "questionnaire"));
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
