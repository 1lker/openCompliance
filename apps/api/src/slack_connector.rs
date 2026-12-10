//! `open_compliance_slack::slack_connector`, with the Slack tests that call handlers through the
//! router's helper, and the fake Slack other modules' tests use.

pub(crate) use open_compliance_slack::slack_connector::*;
#[cfg(test)]
pub(crate) mod tests;
