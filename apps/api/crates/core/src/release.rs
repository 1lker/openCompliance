//! The release this server belongs to, as the image build names it.

use std::{env, sync::OnceLock};

/// What a build that the image workflow did not make reports.
pub const UNNAMED: &str = "dev";

/// `OPEN_COMPLIANCE_RELEASE`, which the published image sets from its tag (`0.1.2`, or
/// `main-<commit>` for a build of main); `dev` for any other build. Only tag characters are kept,
/// so the value can be shown, logged and stored as it is.
pub fn release() -> &'static str {
    static RELEASE: OnceLock<String> = OnceLock::new();
    RELEASE.get_or_init(|| named(env::var("OPEN_COMPLIANCE_RELEASE").ok()))
}

fn named(value: Option<String>) -> String {
    value
        .filter(|value| is_release_name(value))
        .unwrap_or_else(|| UNNAMED.to_owned())
}

/// A release name: 1 to 64 letters, digits, `.`, `_`, `+` or `-`.
pub fn is_release_name(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_release_is_named_by_its_tag_and_anything_else_is_dev() {
        assert_eq!(named(Some("0.1.2".to_owned())), "0.1.2");
        assert_eq!(named(Some("main-1f5b8d3".to_owned())), "main-1f5b8d3");
        assert_eq!(named(None), "dev");
        assert_eq!(named(Some(String::new())), "dev");
        assert_eq!(named(Some("0.1.2 <script>".to_owned())), "dev");
        assert_eq!(named(Some("v".repeat(65))), "dev");
    }
}
