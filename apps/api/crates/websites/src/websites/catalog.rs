//! The website rules as the test catalog describes them. Every threshold is a constant of
//! [`super`].

use super::rules::Rule;
use crate::connector_contract::{
    Provider, RuleIdentity,
    catalog::{CatalogRule, RuleVersion},
};

macro_rules! rule {
    ($name:ident, $id:literal, $prefix:literal, $title:literal, $statement:literal) => {
        pub(crate) const $name: RuleIdentity = RuleIdentity {
            id: $id,
            version: concat!($id, "@1"),
            provider: Provider::Websites,
            permissions: &[],
            check_prefix: $prefix,
            record_addressed: true,
            title: $title,
            statement: $statement,
        };
    };
}

rule!(
    CERTIFICATE_VALID,
    "website-certificate-valid",
    "website-certificate",
    "Website certificate valid",
    "Every listed website must serve a publicly trusted, unexpired certificate for its name over TLS 1.2 or TLS 1.3."
);
rule!(
    CERTIFICATE_RENEWED,
    "website-certificate-renewed-in-time",
    "website-renewal",
    "Website certificate renewed in time",
    "The certificate of every listed website must be renewed at least 14 days before it ends."
);
rule!(
    OUTDATED_TLS_REFUSED,
    "website-outdated-tls-refused",
    "website-outdated-tls",
    "Website refuses TLS 1.0 and 1.1",
    "Every listed website must refuse connections over TLS 1.0 and TLS 1.1."
);
rule!(
    HTTP_REDIRECTS,
    "website-http-redirects-to-https",
    "website-redirect",
    "Website redirects HTTP to HTTPS",
    "Every listed website must send visitors who arrive without encryption to HTTPS."
);

pub(crate) fn identity(rule: Rule) -> RuleIdentity {
    match rule {
        Rule::CertificateValid => CERTIFICATE_VALID,
        Rule::CertificateRenewed => CERTIFICATE_RENEWED,
        Rule::OutdatedTlsRefused => OUTDATED_TLS_REFUSED,
        Rule::HttpRedirects => HTTP_REDIRECTS,
    }
}

/// The rule a stored rule identifier, with or without its version, names.
pub(crate) fn rule_of(identifier: &str) -> Option<Rule> {
    super::rules::ALL.into_iter().find(|rule| {
        let identity = rule.identity();
        identity.id == identifier || identity.version == identifier
    })
}

pub(crate) fn entry(rule: Rule) -> &'static CatalogRule {
    &CATALOG[rule as usize]
}

const LISTED: &str = "The websites listed on the Websites screen.";

/// In the order of [`super::rules::ALL`].
pub const CATALOG: [CatalogRule; 4] = [
    CatalogRule {
        rule: CERTIFICATE_VALID,
        resource_scope: LISTED,
        how_to_fix: "Install a certificate from a publicly trusted authority that covers this exact host name, with the whole chain the authority gave you, and turn on TLS 1.2 or TLS 1.3 at the web server, load balancer or content delivery network that answers for the name. When evidence is insufficient, check that the name resolves to a public address and that port 443 can be reached from the server that runs Open Compliance, then run the test again.",
        versions: &[RuleVersion {
            version: CERTIFICATE_VALID.version,
            why_it_matters: Some(
                "With an expired or wrong certificate, visitors can't tell your website from a copy.",
            ),
            checks: "Connects to each listed website on port 443 and offers TLS 1.2 and TLS 1.3, as a current browser does.",
            passes_when: "The connection opens with a certificate that covers the host name, is within its dates and leads to an authority browsers trust.",
            fails_when: "The certificate has expired, is not valid yet, is for another name or is not publicly trusted, or the server refuses TLS 1.2 and TLS 1.3.",
            insufficient_when: "The website could not be reached, the connection broke off, or the name does not resolve or leads to an address that is not public, which is never contacted.",
        }],
    },
    CatalogRule {
        rule: CERTIFICATE_RENEWED,
        resource_scope: LISTED,
        how_to_fix: "Renew the certificate and install it on every server that answers for the name, then find out why the automatic renewal did not run. If renewal is manual, set it up to run automatically, for example with the ACME protocol.",
        versions: &[RuleVersion {
            version: CERTIFICATE_RENEWED.version,
            why_it_matters: Some(
                "An expired certificate stops visitors from connecting safely, often without warning.",
            ),
            checks: "Reads the dates of the certificate each listed website serves on port 443, also when the certificate is not trusted.",
            passes_when: "The certificate stays valid for at least 14 more days. One issued for less than 56 days needs a quarter of its lifetime left instead.",
            fails_when: "Less time is left, or the certificate has expired.",
            insufficient_when: "The website could not be reached or served no certificate that could be read.",
        }],
    },
    CatalogRule {
        rule: OUTDATED_TLS_REFUSED,
        resource_scope: LISTED,
        how_to_fix: "Set TLS 1.2 as the lowest protocol at the web server, load balancer or content delivery network that answers for the name. In nginx: ssl_protocols TLSv1.2 TLSv1.3. In Apache: SSLProtocol -all +TLSv1.2 +TLSv1.3.",
        versions: &[RuleVersion {
            version: OUTDATED_TLS_REFUSED.version,
            why_it_matters: Some(
                "TLS 1.0 and 1.1 have known weaknesses that can expose what visitors send.",
            ),
            checks: "Offers each listed website a connection with nothing newer than TLS 1.1, then one with nothing newer than TLS 1.0, on port 443 of the same address.",
            passes_when: "The server ends both.",
            fails_when: "The server accepts either one. Both protocols were retired in 2021 (RFC 8996).",
            insufficient_when: "The website could not be reached, or an answer was neither an acceptance nor a refusal.",
        }],
    },
    CatalogRule {
        rule: HTTP_REDIRECTS,
        resource_scope: LISTED,
        how_to_fix: "Answer every request on port 80 with a permanent redirect to the same address under https://, or, if another listed website answers on port 80, stop listening there. Most content delivery networks have a setting for it, often called Always use HTTPS.",
        versions: &[RuleVersion {
            version: HTTP_REDIRECTS.version,
            why_it_matters: Some(
                "Over plain HTTP, anyone on the way can read or change what a visitor sees.",
            ),
            checks: "Asks each listed website for its start page on port 80, without encryption, and reads the first answer. The redirect is not followed.",
            passes_when: "The answer redirects to an https:// address, or the website refuses connections on port 80 while another listed website answers there in the same run.",
            fails_when: "The website answers with a page, or redirects to an address that is not encrypted.",
            insufficient_when: "The website could not be reached, or answered with an error that does not say what visitors get. Also when it refuses connections on port 80 and no listed website answered there in the same run: the server's own network may be blocking the port.",
        }],
    },
];
