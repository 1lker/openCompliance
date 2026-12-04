//! The DNS reads an email domain run makes, behind a trait so tests answer from recorded
//! responses and never reach the network.

use std::io;

use futures_util::future::BoxFuture;
use hickory_resolver::{
    Resolver, TokioResolver,
    net::{DnsError, NetError},
    proto::{
        dnssec::Proof,
        op::ResponseCode,
        rr::{RData, RecordType},
    },
};

/// Why a name could not be read. Each is insufficient evidence, never an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reason {
    Timeout,
    ServerFailure,
    Refused,
    /// The response did not fit and could not be retried over TCP.
    Truncated,
    Unavailable,
}

impl Reason {
    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::Timeout => "the lookup timed out",
            Self::ServerFailure => "the resolver answered with a server failure",
            Self::Refused => "the resolver refused the lookup",
            Self::Truncated => "the answer was truncated and could not be retried",
            Self::Unavailable => "the resolver could not be reached",
        }
    }
}

/// What a name holds. No text records is a real answer: the name does not exist, or it
/// exists without a TXT record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Answer {
    /// One entry per TXT record, the record's character strings joined.
    pub(crate) texts: Vec<String>,
    /// The first alias the lookup followed, when the name is one.
    pub(crate) alias: Option<String>,
    /// The name does not exist at all (NXDOMAIN), as opposed to holding no TXT record.
    pub(crate) nonexistent: bool,
}

impl Answer {
    #[cfg(test)]
    pub(crate) fn texts(texts: &[&str]) -> Self {
        Self {
            texts: texts.iter().map(|text| (*text).to_owned()).collect(),
            alias: None,
            nonexistent: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn none() -> Self {
        Self::texts(&[])
    }
}

pub(crate) type Read = Result<Answer, Reason>;

/// Whether the zone's records can be trusted as published.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Dnssec {
    Validated,
    NotSigned,
    /// The resolver could not say. Never read as signed.
    NotDeterminable,
}

impl Dnssec {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Validated => "validated",
            Self::NotSigned => "not_signed",
            Self::NotDeterminable => "not_determinable",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "validated" => Self::Validated,
            "not_signed" => Self::NotSigned,
            "not_determinable" => Self::NotDeterminable,
            _ => return None,
        })
    }
}

pub(crate) trait DnsResolver: Send + Sync {
    /// The TXT records at a fully qualified name written without its trailing dot.
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Read>;
    /// The DNSSEC status of the zone that holds the name.
    fn dnssec<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Dnssec>;
    /// The resolver as an auditor reads it in the evidence.
    fn describe(&self) -> &str;
}

/// The operating system's resolver configuration. Records are read through a plain
/// lookup so a resolver that cannot carry DNSSEC data still answers; DNSSEC status is a
/// second lookup that validates, and a failure of it says only that the status is not
/// determinable.
pub(crate) struct SystemResolver {
    plain: TokioResolver,
    validating: TokioResolver,
}

const DESCRIPTION: &str = "the system resolver";

impl SystemResolver {
    pub(crate) fn from_system() -> io::Result<Self> {
        let build = |validate: bool| -> io::Result<TokioResolver> {
            let mut builder = Resolver::builder_tokio().map_err(io::Error::other)?;
            let options = builder.options_mut();
            options.try_tcp_on_error = true;
            options.validate = validate;
            builder.build().map_err(io::Error::other)
        };
        Ok(Self {
            plain: build(false)?,
            validating: build(true)?,
        })
    }
}

/// The resolver of a host whose system configuration could not be read: every lookup is
/// insufficient evidence and no DNSSEC status is determinable.
struct NoResolver;

impl DnsResolver for NoResolver {
    fn txt<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Read> {
        Box::pin(async { Err(Reason::Unavailable) })
    }

    fn dnssec<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Dnssec> {
        Box::pin(async { Dnssec::NotDeterminable })
    }

    fn describe(&self) -> &str {
        "no resolver (the system DNS configuration could not be read)"
    }
}

/// The system resolver, or one that reads nothing when the system has no usable configuration.
pub(crate) fn system_resolver() -> std::sync::Arc<dyn DnsResolver> {
    match SystemResolver::from_system() {
        Ok(resolver) => std::sync::Arc::new(resolver),
        Err(error) => {
            tracing::warn!("Email domain checks cannot read DNS: {error}");
            std::sync::Arc::new(NoResolver)
        }
    }
}

fn fully_qualified(name: &str) -> String {
    format!("{name}.")
}

fn reason(error: &NetError) -> Reason {
    match error {
        NetError::Timeout => Reason::Timeout,
        NetError::Truncated => Reason::Truncated,
        NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail)) => Reason::ServerFailure,
        NetError::Dns(DnsError::ResponseCode(ResponseCode::Refused)) => Reason::Refused,
        _ => Reason::Unavailable,
    }
}

impl DnsResolver for SystemResolver {
    fn txt<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Read> {
        Box::pin(async move {
            match self
                .plain
                .lookup(fully_qualified(name), RecordType::TXT)
                .await
            {
                Ok(lookup) => {
                    let mut alias = None;
                    let mut texts = Vec::new();
                    for record in lookup.answers() {
                        match &record.data {
                            RData::TXT(text) => texts.push(
                                text.txt_data
                                    .iter()
                                    .map(|part| String::from_utf8_lossy(part))
                                    .collect::<String>(),
                            ),
                            RData::CNAME(target) if alias.is_none() => {
                                alias = Some(target.0.to_utf8().trim_end_matches('.').to_owned());
                            }
                            _ => {}
                        }
                    }
                    Ok(Answer {
                        texts,
                        alias,
                        nonexistent: false,
                    })
                }
                Err(NetError::Dns(DnsError::NoRecordsFound(none))) => Ok(Answer {
                    texts: Vec::new(),
                    alias: None,
                    nonexistent: none.response_code == ResponseCode::NXDomain,
                }),
                Err(error) => Err(reason(&error)),
            }
        })
    }

    fn dnssec<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Dnssec> {
        Box::pin(async move {
            match self
                .validating
                .lookup(fully_qualified(name), RecordType::TXT)
                .await
            {
                Ok(lookup) => {
                    let mut status = None;
                    for proof in lookup.answers().iter().map(|record| record.proof) {
                        status = Some(match (status, proof) {
                            (_, Proof::Bogus | Proof::Indeterminate) => {
                                return Dnssec::NotDeterminable;
                            }
                            (Some(Dnssec::NotSigned), _) | (_, Proof::Insecure) => {
                                Dnssec::NotSigned
                            }
                            _ => Dnssec::Validated,
                        });
                    }
                    status.unwrap_or(Dnssec::NotDeterminable)
                }
                Err(_) => Dnssec::NotDeterminable,
            }
        })
    }

    fn describe(&self) -> &str {
        DESCRIPTION
    }
}
