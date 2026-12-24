//! The email domain rules as the test catalog describes them. Rule text, parameters and
//! fixes come from the audited research of 4 December 2026 (`tests-email-domain.json`);
//! every threshold is a constant of [`super`] with its source.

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
            provider: Provider::EmailDomain,
            permissions: &[],
            check_prefix: $prefix,
            record_addressed: true,
            title: $title,
            statement: $statement,
        };
    };
}

rule!(
    SPF_PUBLISHED,
    "email-domain-spf-record-published",
    "email-spf-published",
    "SPF record published",
    "Every sending domain must publish exactly one SPF record."
);
rule!(
    SPF_FAILS_UNAPPROVED,
    "email-domain-spf-fails-unapproved-senders",
    "email-spf-all",
    "SPF fails unapproved senders",
    "The SPF record of every sending domain must end in -all or ~all, so mail from a sender it does not list fails."
);
rule!(
    SPF_LOOKUP_LIMIT,
    "email-domain-spf-within-dns-lookup-limit",
    "email-spf-lookups",
    "SPF within the lookup limit",
    "The SPF record of every sending domain must need no more than 10 DNS lookups to evaluate, counting every nested include."
);
rule!(
    DKIM_KEY_PUBLISHED,
    "email-domain-dkim-key-published",
    "email-dkim-key",
    "DKIM key published",
    "Every DKIM selector listed for a sending domain must publish a public key that is present, not revoked and not in testing mode."
);
rule!(
    DKIM_KEY_STRENGTH,
    "email-domain-dkim-key-strength",
    "email-dkim-strength",
    "DKIM key strength",
    "Every RSA DKIM key published for a sending domain must be at least 2048 bits long."
);
rule!(
    DMARC_PUBLISHED,
    "email-domain-dmarc-record-published",
    "email-dmarc-record",
    "DMARC record published",
    "Every sending domain must be covered by exactly one DMARC record with a valid policy."
);
rule!(
    DMARC_POLICY,
    "email-domain-dmarc-policy-reject",
    "email-dmarc-policy",
    "DMARC policy set to reject",
    "The DMARC policy that applies to every sending domain must be reject, with no partial percentage and no testing flag."
);
rule!(
    DMARC_SUBDOMAIN_POLICY,
    "email-domain-dmarc-subdomain-policy",
    "email-dmarc-subdomain",
    "DMARC subdomain policy",
    "No DMARC subdomain policy of a sending domain may be weaker than reject."
);
rule!(
    DMARC_AGGREGATE_ADDRESS,
    "email-domain-dmarc-aggregate-report-address",
    "email-dmarc-rua",
    "DMARC aggregate report address",
    "The DMARC record that applies to every sending domain must ask for aggregate reports at a mailto address."
);
rule!(
    DMARC_FAILURE_ADDRESS,
    "email-domain-dmarc-failure-report-address",
    "email-dmarc-ruf",
    "DMARC failure report address",
    "The DMARC record that applies to every sending domain must name a mailto address for failure reports."
);
rule!(
    DMARC_REPORT_AUTHORISED,
    "email-domain-dmarc-report-destination-authorised",
    "email-dmarc-destination",
    "DMARC report destinations authorised",
    "Every DMARC report address on another domain must be authorised by that domain."
);
rule!(
    PARKED_DOMAIN,
    "email-domain-parked-domains-reject-mail",
    "email-parked",
    "Parked domain refuses mail",
    "Every parked domain must publish the SPF record v=spf1 -all and an enforced DMARC policy of reject."
);

pub(crate) fn identity(rule: Rule) -> RuleIdentity {
    match rule {
        Rule::SpfPublished => SPF_PUBLISHED,
        Rule::SpfFailsUnapproved => SPF_FAILS_UNAPPROVED,
        Rule::SpfLookupLimit => SPF_LOOKUP_LIMIT,
        Rule::DkimKeyPublished => DKIM_KEY_PUBLISHED,
        Rule::DkimKeyStrength => DKIM_KEY_STRENGTH,
        Rule::DmarcPublished => DMARC_PUBLISHED,
        Rule::DmarcPolicy => DMARC_POLICY,
        Rule::DmarcSubdomainPolicy => DMARC_SUBDOMAIN_POLICY,
        Rule::DmarcAggregateAddress => DMARC_AGGREGATE_ADDRESS,
        Rule::DmarcFailureAddress => DMARC_FAILURE_ADDRESS,
        Rule::DmarcReportAuthorised => DMARC_REPORT_AUTHORISED,
        Rule::ParkedDomain => PARKED_DOMAIN,
    }
}

/// The rule a stored rule identifier, with or without its version, names.
pub(crate) fn rule_of(identifier: &str) -> Option<Rule> {
    super::rules::ALL.into_iter().find(|rule| {
        let identity = rule.identity();
        identity.id == identifier || identity.version == identifier
    })
}

const SENDING: &str = "The sending domains listed on the Email domains screen.";

pub const CATALOG: [CatalogRule; 12] = [
    CatalogRule {
        rule: SPF_PUBLISHED,
        resource_scope: SENDING,
        how_to_fix: "Publish one SPF TXT record at each sending domain that lists every approved sender (Google Workspace: include:_spf.google.com; Microsoft 365: include:spf.protection.outlook.com), and merge duplicate records into one. When evidence is insufficient, check that the server can reach DNS and run the test again.",
        versions: &[RuleVersion {
            version: SPF_PUBLISHED.version,
            checks: "Counts the TXT records beginning v=spf1 at each sending domain.",
            passes_when: "Exactly one SPF record is published at the domain.",
            fails_when: "The domain has no SPF record, or more than one, which receivers treat as a permanent error.",
            insufficient_when: "The DNS lookup returned an error or timed out. An answer with no record is not an error.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: SPF_FAILS_UNAPPROVED,
        resource_scope: SENDING,
        how_to_fix: "End the SPF record with -all (hard fail) or ~all (soft fail) after listing every approved sender. Microsoft recommends -all for Microsoft 365 domains and Google recommends ~all.",
        versions: &[RuleVersion {
            version: SPF_FAILS_UNAPPROVED.version,
            checks: "Reads the final all mechanism of each sending domain's SPF record, following a redirect when the record has no all.",
            passes_when: "The final all is -all or ~all.",
            fails_when: "The record ends in +all, ?all or a bare all, has neither an all nor a redirect, holds a term that is not valid SPF, or the domain has no SPF record.",
            insufficient_when: "A DNS lookup failed, or a redirect loops or cannot be followed.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: SPF_LOOKUP_LIMIT,
        resource_scope: SENDING,
        how_to_fix: "Remove unused include terms, replace stable vendor includes with ip4 or ip6 terms, or move bulk senders to a subdomain with its own SPF record.",
        versions: &[RuleVersion {
            version: SPF_LOOKUP_LIMIT.version,
            checks: "Counts the include, a, mx, ptr, exists and redirect terms in each sending domain's SPF record and in every record it includes or redirects to.",
            passes_when: "The count is at most 10, the limit receivers apply (RFC 7208).",
            fails_when: "The count is above 10, or an included record does not publish exactly one SPF record or a record holds a term that is not valid SPF, which receivers treat as a permanent error. A domain with no SPF record has nothing to count and is not applicable.",
            insufficient_when: "A DNS lookup failed, or an include is written through a macro that cannot be expanded.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DKIM_KEY_PUBLISHED,
        resource_scope: SENDING,
        how_to_fix: "Google Workspace: in the Admin console open Authenticate email, generate the key and publish the TXT record at google._domainkey. Microsoft 365: publish the selector1 and selector2 CNAME records the Defender portal shows, then turn signing on. A published key does not prove the platform signs with it.",
        versions: &[RuleVersion {
            version: DKIM_KEY_PUBLISHED.version,
            checks: "Reads the TXT record at <selector>._domainkey.<domain> for each selector set for a sending domain, following an alias such as the CNAME records Microsoft 365 publishes.",
            passes_when: "Every selector returns one key record whose p tag is not empty and which is not flagged t=y.",
            fails_when: "A selector returns no record, a revoked key (empty p tag), several records or a record in testing mode.",
            insufficient_when: "No selector is set for the domain, since DNS cannot list selectors, or a DNS lookup failed.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DKIM_KEY_STRENGTH,
        resource_scope: SENDING,
        how_to_fix: "Generate a new key at the larger size and publish it under a new selector, or rotate the key. Google Workspace: choose 2048 bits when the DNS host accepts it. Microsoft 365: New-DkimSigningConfig -KeySize takes 1024 or 2048.",
        versions: &[RuleVersion {
            version: DKIM_KEY_STRENGTH.version,
            checks: "Measures the RSA key size of each published DKIM key. Keys of another type are not measured.",
            passes_when: "Every RSA key is at least 2048 bits long.",
            fails_when: "An RSA key is shorter than 2048 bits.",
            insufficient_when: "No key was published to measure, a key cannot be decoded, or a DNS lookup failed.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DMARC_PUBLISHED,
        resource_scope: SENDING,
        how_to_fix: "Publish a TXT record named _dmarc at the domain (or at its second-level domain, which covers subdomains) starting v=DMARC1 with a p tag and an rua address. Set up SPF and DKIM first.",
        versions: &[RuleVersion {
            version: DMARC_PUBLISHED.version,
            checks: "Reads _dmarc.<domain> and, when it holds no valid record, each parent domain in turn (the tree walk of RFC 9989, at most eight reads).",
            passes_when: "The domain's own DMARC record or, when it has none, its Organizational Domain's record (as RFC 9989 picks it) applies, and it has a valid p tag.",
            fails_when: "Neither the domain nor its Organizational Domain publishes a DMARC record (a public suffix's record, psd=y, does not count, and a name with several records is discarded), or the record has no valid p tag.",
            insufficient_when: "A DNS lookup failed.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DMARC_POLICY,
        resource_scope: SENDING,
        how_to_fix: "Raise the policy step by step: p=none while reading reports, then quarantine, then reject, once every legitimate sender passes SPF or DKIM with an aligned domain.",
        versions: &[RuleVersion {
            version: DMARC_POLICY.version,
            checks: "Reads the policy that applies to each sending domain (the sp tag when the record belongs to a parent and has one), the legacy pct tag and the t testing flag.",
            passes_when: "The policy is reject, the pct tag is absent or 100, and the record does not carry t=y.",
            fails_when: "The policy is weaker than reject, pct is below 100, the record carries t=y or an sp or np tag that is not a policy, or no DMARC record applies.",
            insufficient_when: "A DNS lookup failed.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DMARC_SUBDOMAIN_POLICY,
        resource_scope: SENDING,
        how_to_fix: "Set p to reject, remove a weaker or mistyped sp or np tag or set it to reject, and remove t=y and a pct below 100.",
        versions: &[RuleVersion {
            version: DMARC_SUBDOMAIN_POLICY.version,
            checks: "Compares the policy for existing subdomains (the sp tag, or p when there is none) and for subdomains that do not exist (the np tag, or else the policy for existing ones) of the record that applies with reject, and reads the legacy pct tag and the t testing flag.",
            passes_when: "Both policies are reject, the pct tag is absent or 100, and the record does not carry t=y.",
            fails_when: "The policy for either kind of subdomain is weaker than reject, pct is below 100, or the record carries t=y or an sp or np tag that is not a policy. With no DMARC record there is nothing to compare and the test is not applicable.",
            insufficient_when: "A DNS lookup failed. Receivers that implement only RFC 7489 ignore the np tag.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DMARC_AGGREGATE_ADDRESS,
        resource_scope: SENDING,
        how_to_fix: "Add rua=mailto:<shared mailbox or reporting service address> to the DMARC record and review the aggregate reports regularly.",
        versions: &[RuleVersion {
            version: DMARC_AGGREGATE_ADDRESS.version,
            checks: "Reads the rua tag of the DMARC record that applies to each sending domain.",
            passes_when: "The record has an rua tag with at least one valid mailto address.",
            fails_when: "The record has no rua tag or no valid mailto address in it, or no DMARC record applies.",
            insufficient_when: "A DNS lookup failed. Whether the reports are read is not visible in DNS.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DMARC_FAILURE_ADDRESS,
        resource_scope: SENDING,
        how_to_fix: "Add ruf=mailto:<mailbox> to the DMARC record. Microsoft 365 does not send failure reports and Gmail does not support ruf, so this only helps with receivers that do.",
        versions: &[RuleVersion {
            version: DMARC_FAILURE_ADDRESS.version,
            checks: "Reads the ruf tag of the DMARC record that applies to each sending domain.",
            passes_when: "The record has a ruf tag with at least one valid mailto address.",
            fails_when: "The record has no ruf tag or no valid mailto address in it, or no DMARC record applies.",
            insufficient_when: "A DNS lookup failed.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: DMARC_REPORT_AUTHORISED,
        resource_scope: SENDING,
        how_to_fix: "Ask the owner of the address domain (often a DMARC reporting service) to publish the authorisation TXT record, or use an address on your own domain.",
        versions: &[RuleVersion {
            version: DMARC_REPORT_AUTHORISED.version,
            checks: "For each rua or ruf address on a domain other than the policy domain, reads <policy-domain>._report._dmarc.<address domain> and its wildcard form, looking for a record beginning v=DMARC1. No record is needed for a domain under or above the policy domain, or for one with the same Organizational Domain (as the tree walk of RFC 9989 finds it).",
            passes_when: "Every report address on another domain has an authorisation record, or needs none.",
            fails_when: "A report address on another domain has no authorisation record, so receivers do not deliver reports to it.",
            insufficient_when: "A DNS lookup failed. A domain whose record names no report address has nothing to authorise and is not applicable.",
            ..RuleVersion::BASE
        }],
    },
    CatalogRule {
        rule: PARKED_DOMAIN,
        resource_scope: "The parked domains listed on the Email domains screen: domains that never send mail.",
        how_to_fix: "Publish v=spf1 -all and v=DMARC1; p=reject; at each domain that never sends mail, including an unused onmicrosoft.com domain.",
        versions: &[RuleVersion {
            version: PARKED_DOMAIN.version,
            checks: "Reads the SPF record and the DMARC policy that applies to each parked domain, with its legacy pct tag and t testing flag.",
            passes_when: "The SPF record is exactly v=spf1 -all, the DMARC policy is reject, the pct tag is absent or 100, and the record does not carry t=y.",
            fails_when: "A parked domain has no SPF record, one that lists senders or does not end in -all, a DMARC policy weaker than reject, or one with pct below 100, t=y, or an sp or np tag that is not a policy.",
            insufficient_when: "A DNS lookup failed.",
            ..RuleVersion::BASE
        }],
    },
];

/// The catalog entry of a rule.
pub(crate) fn entry(rule: Rule) -> &'static CatalogRule {
    let id = rule.identity().id;
    CATALOG
        .iter()
        .find(|entry| entry.rule.id == id)
        .unwrap_or_else(|| unreachable!("every rule is in the catalog"))
}
