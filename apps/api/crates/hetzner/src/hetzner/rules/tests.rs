use super::{
    super::client::{AppliedFirewall, CertificateStatus, PublicAddresses, Service, UsedBy},
    *,
};

const ADMIN: usize = 0;
const FIREWALL: usize = 1;
const BACKUPS: usize = 2;
const HTTPS: usize = 3;

fn listing<T>(items: Vec<T>) -> Listing<T> {
    Listing { items, error: None }
}

/// A run over one project where every test passes.
fn passing() -> Inputs {
    let observed_at = Utc::now();
    Inputs {
        observed_at,
        parameters: Parameters::default(),
        projects: vec![Project {
            name: "Production".into(),
            servers: listing(vec![Server {
                id: 1,
                name: "web".into(),
                addresses: PublicAddresses {
                    ipv4: true,
                    ipv6: false,
                    floating: false,
                },
                firewalls: Some(vec![AppliedFirewall {
                    id: 1,
                    status: APPLIED.into(),
                }]),
                backups: Some(true),
                labels: Vec::new(),
            }]),
            firewalls: listing(vec![Firewall {
                id: 1,
                name: "web".into(),
                inbound: vec![inbound("22", &["203.0.113.0/24"])],
            }]),
            load_balancers: listing(vec![LoadBalancer {
                id: 1,
                name: "edge".into(),
                public: true,
                services: vec![service("https")],
            }]),
            certificates: listing(vec![Certificate {
                id: 1,
                name: "site".into(),
                not_valid_after: Some(observed_at + Duration::days(60)),
                status: None,
                used_by: vec![UsedBy {
                    id: 1,
                    kind: "load_balancer".into(),
                }],
            }]),
        }],
    }
}

fn inbound(port: &str, sources: &[&str]) -> InboundRule {
    InboundRule {
        protocol: "tcp".into(),
        port: Some(port.into()),
        sources: sources.iter().map(|&source| source.into()).collect(),
    }
}

fn service(protocol: &str) -> Service {
    Service {
        protocol: protocol.into(),
        listen_port: 443,
    }
}

/// Every rule passes on a sound project, and one change to it gives the stated outcome: a wrong
/// pass would be recorded as evidence.
#[test]
fn each_rule_passes_fails_and_never_passes_what_it_could_not_read() {
    use Outcome::{Failed, InsufficientEvidence, NotApplicable, Passed};
    type Change = fn(&mut Inputs);
    fn server(inputs: &mut Inputs) -> &mut Server {
        &mut inputs.projects[0].servers.items[0]
    }
    fn sources(inputs: &mut Inputs, port: &str, sources: &[&str]) {
        inputs.projects[0].firewalls.items[0].inbound = vec![inbound(port, sources)];
    }
    fn cert(inputs: &mut Inputs) -> &mut Certificate {
        &mut inputs.projects[0].certificates.items[0]
    }
    fn status(issuance: &str, renewal: &str) -> Option<CertificateStatus> {
        Some(CertificateStatus {
            issuance: Some(issuance.into()),
            renewal: Some(renewal.into()),
        })
    }

    let cases: &[(&str, usize, Outcome, Change)] = &[
        ("SSH open", ADMIN, Failed, |i| {
            sources(i, "22", &["0.0.0.0/0"])
        }),
        ("RDP in a range", ADMIN, Failed, |i| {
            sources(i, "3000-4000", &["0.0.0.0/0"])
        }),
        ("two halves", ADMIN, Failed, |i| {
            sources(i, "22", &["0.0.0.0/1", "128.0.0.0/1"])
        }),
        ("HTTPS open", ADMIN, Passed, |i| {
            sources(i, "443", &["0.0.0.0/0"])
        }),
        ("IPv6 open, server on IPv4", ADMIN, Passed, |i| {
            sources(i, "22", &["::/0"])
        }),
        ("IPv4 open, server on IPv6", ADMIN, Passed, |i| {
            sources(i, "22", &["0.0.0.0/0"]);
            server(i).addresses = PublicAddresses {
                ipv6: true,
                ..Default::default()
            };
        }),
        ("IPv6 open, server on IPv6", ADMIN, Failed, |i| {
            sources(i, "22", &["::/0"]);
            server(i).addresses = PublicAddresses {
                ipv6: true,
                ..Default::default()
            };
        }),
        ("IPv6 open, Floating IP", ADMIN, InsufficientEvidence, |i| {
            sources(i, "22", &["::/0"]);
            server(i).addresses.floating = true;
        }),
        ("unreadable port", ADMIN, InsufficientEvidence, |i| {
            sources(i, "ssh", &["0.0.0.0/0"])
        }),
        ("firewall not listed", ADMIN, InsufficientEvidence, |i| {
            i.projects[0].firewalls.items.clear();
        }),
        ("no firewall", ADMIN, Failed, |i| {
            server(i).firewalls = Some(Vec::new())
        }),
        ("no firewall", FIREWALL, Failed, |i| {
            server(i).firewalls = Some(Vec::new())
        }),
        (
            "firewalls not stated",
            FIREWALL,
            InsufficientEvidence,
            |i| server(i).firewalls = None,
        ),
        ("firewall pending", FIREWALL, InsufficientEvidence, |i| {
            server(i).firewalls.as_mut().unwrap()[0].status = "pending".into();
        }),
        ("private server", FIREWALL, NotApplicable, |i| {
            server(i).addresses = PublicAddresses::default();
        }),
        ("backups off", BACKUPS, Failed, |i| {
            server(i).backups = Some(false)
        }),
        ("backups not stated", BACKUPS, InsufficientEvidence, |i| {
            server(i).backups = None
        }),
        ("left out by label", BACKUPS, NotApplicable, |i| {
            server(i).backups = Some(false);
            server(i).labels = vec!["role=node".into()];
            i.parameters.servers_without_backup_labels = vec!["role=node".into()];
        }),
        ("HTTP", HTTPS, Failed, |i| {
            i.projects[0].load_balancers.items[0]
                .services
                .push(service("http"));
        }),
        ("unknown protocol", HTTPS, InsufficientEvidence, |i| {
            i.projects[0].load_balancers.items[0]
                .services
                .push(service("udp"));
        }),
        ("only TCP", HTTPS, NotApplicable, |i| {
            i.projects[0].load_balancers.items[0].services = vec![service("tcp")];
        }),
        ("expired", CERTIFICATES, Failed, |i| {
            cert(i).not_valid_after = Some(i.observed_at)
        }),
        ("expires within the days set", CERTIFICATES, Failed, |i| {
            i.parameters.min_certificate_days = Some(90);
        }),
        ("renewal failed", CERTIFICATES, Failed, |i| {
            cert(i).status = status("completed", "failed");
        }),
        (
            "still being issued",
            CERTIFICATES,
            InsufficientEvidence,
            |i| {
                cert(i).status = status("pending", "unavailable");
            },
        ),
        ("not in use", CERTIFICATES, NotApplicable, |i| {
            cert(i).not_valid_after = Some(i.observed_at);
            cert(i).used_by.clear();
        }),
    ];
    for (i, rule) in RULES.iter().enumerate() {
        assert_eq!(passing().assessment(i).outcome, Passed, "{}", rule.id);

        let mut unread = passing();
        let refused = Project::unread("Staging", SourceError::Authentication);
        unread.projects.push(refused);
        assert_eq!(
            unread.assessment(i).outcome,
            InsufficientEvidence,
            "{}",
            rule.id
        );
    }
    for (name, rule, expected, change) in cases {
        let mut inputs = passing();
        change(&mut inputs);
        assert_eq!(
            inputs.assessment(*rule).outcome,
            *expected,
            "{}: {name}",
            RULES[*rule].id
        );
    }
    // A failure stands even when another project could not be read.
    let mut both = passing();
    server(&mut both).backups = Some(false);
    let refused = Project::unread("Staging", SourceError::Authentication);
    both.projects.push(refused);
    assert_eq!(both.assessment(BACKUPS).outcome, Failed);
}
