use std::io::{self, Read};

use chrono::{DateTime, Utc};
use serde::Deserialize;

use super::report::{self, CHECK_ID, MAX_REPORT_BYTES, ReportedVerdict, SCANNER_VERSION};

#[derive(Deserialize)]
struct Attachment {
    evidence: Projection,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Projection {
    source_digest: String,
    scanner_version: String,
    account_id: String,
    check_id: String,
    resource_id: String,
    observed_at: DateTime<Utc>,
    reported_verdict: ReportedVerdict,
}

fn bounded(input: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other(
            "Prowler verification input exceeds its limit",
        ));
    }
    Ok(bytes)
}

pub(crate) fn verify(attachment: impl Read, source: impl Read) -> io::Result<&'static str> {
    let Attachment { evidence } = serde_json::from_slice(&bounded(attachment, 16 * 1024)?)
        .map_err(|_| io::Error::other("Invalid Prowler attachment response"))?;
    let bytes = bounded(source, MAX_REPORT_BYTES)?;
    let source =
        std::str::from_utf8(&bytes).map_err(|_| io::Error::other("Invalid UTF-8 report"))?;
    let digest = report::source_digest(source).map_err(|_| io::Error::other("Invalid report"))?;
    if digest != evidence.source_digest {
        return Err(io::Error::other("Prowler report digest mismatch"));
    }
    let finding = report::parse(source, &evidence.account_id)
        .map_err(|_| io::Error::other("Invalid or out-of-scope Prowler report"))?;
    if !report::valid_account_id(&evidence.account_id)
        || evidence.scanner_version != SCANNER_VERSION
        || evidence.check_id != CHECK_ID
        || evidence.resource_id != finding.resource_id
        || evidence.observed_at != finding.observed_at
        || evidence.reported_verdict != finding.verdict
    {
        return Err(io::Error::other("Prowler evidence differs from the report"));
    }
    Ok(match finding.verdict {
        ReportedVerdict::Pass => "pass",
        ReportedVerdict::Fail => "fail",
    })
}
