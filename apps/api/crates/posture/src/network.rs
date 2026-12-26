//! Which ports an inbound firewall rule opens to the whole internet.

/// The remote administration ports of Security Hub CSPM EC2.53 (IPv4) and EC2.54 (IPv6), a
/// default Security Hub does not let the user change.
/// https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-53
pub const ADMIN_PORTS: &[i32] = &[22, 3389];
/// The source ranges that mean the whole internet.
pub const ANYWHERE_IPV4: &str = "0.0.0.0/0";
const ANYWHERE_IPV6: &str = "::/0";
/// The protocol value of a rule that allows every protocol and every port.
pub const EVERY_PROTOCOL: &str = "-1";
/// TCP and UDP, by name and by protocol number.
const PORT_PROTOCOLS: &[&str] = &["tcp", "udp", "6", "17"];

/// One inbound security group rule, as far as its reach depends on it.
#[derive(Clone, Copy, Debug)]
pub struct InboundRule<'a> {
    pub protocol: &'a str,
    pub from_port: Option<i32>,
    pub to_port: Option<i32>,
    pub cidr_ipv4: Option<&'a str>,
    pub cidr_ipv6: Option<&'a str>,
}

/// The ports of `watched` an inbound rule opens to the whole internet. A rule without a port
/// range opens every port.
pub fn open_ports(rule: InboundRule<'_>, watched: &[i32]) -> Vec<i32> {
    let anywhere = rule.cidr_ipv4 == Some(ANYWHERE_IPV4) || rule.cidr_ipv6 == Some(ANYWHERE_IPV6);
    let every_protocol = rule.protocol == EVERY_PROTOCOL;
    if !anywhere || !(every_protocol || PORT_PROTOCOLS.contains(&rule.protocol)) {
        return Vec::new();
    }
    watched
        .iter()
        .copied()
        .filter(|port| {
            every_protocol
                || match (rule.from_port, rule.to_port) {
                    (Some(from), Some(to)) if from >= 0 && to >= 0 => from <= *port && *port <= to,
                    _ => true,
                }
        })
        .collect()
}
