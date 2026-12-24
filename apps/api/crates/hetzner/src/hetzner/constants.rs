//! Hetzner Cloud API facts the connector relies on, in one place.

/// The only origin the connector calls. The API has no regional or self-hosted address.
pub const API_ORIGIN: &str = "https://api.hetzner.cloud";

/// Servers with their public addresses, applied firewalls and backup window.
pub const SERVERS_PATH: &str = "/v1/servers";

/// Firewalls with their rules.
pub const FIREWALLS_PATH: &str = "/v1/firewalls";

/// Load balancers with their services.
pub const LOAD_BALANCERS_PATH: &str = "/v1/load_balancers";

/// TLS certificates with their validity and what uses them.
pub const CERTIFICATES_PATH: &str = "/v1/certificates";

/// The most records Hetzner returns on one page.
pub const PER_PAGE: usize = 50;

/// Oldest first, so a record created while the listing is read lands on the last page.
pub const SORT: &str = "id:asc";

/// The most pages one listing reads before the run calls it a pagination gap.
pub const MAX_PAGES: u32 = 200;

/// The longest resource name the connector keeps.
pub const NAME_MAX: usize = 255;

/// The longest project name an administrator may enter.
pub const PROJECT_NAME_MAX: usize = 100;

/// The longest API token the connector accepts. Hetzner does not document a length.
pub const TOKEN_MAX: usize = 512;

/// The inbound TCP ports that administer a server, with what listens there.
pub const ADMIN_PORTS: [(u16, &str); 2] = [(22, "SSH"), (3389, "RDP")];
