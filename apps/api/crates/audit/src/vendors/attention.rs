//! When a vendor needs attention: its review is due soon or overdue, or the certificate from its
//! latest review is expiring or expired. Only an approved or in-use vendor needs attention:
//! review dates start at approval and stop when the vendor ends. The rule is defined once here,
//! against the database's UTC date and the deployment's due-soon window
//! (`OPEN_COMPLIANCE_DUE_SOON_DAYS`), and used by the register, Overview and the vendor owner's
//! My work, which feeds notifications.

use crate::control_register::{TODAY_UTC, date_overdue};

/// SQL join adding `certificate` (name and expiry) from the latest review of vendor revision `v`
/// that recorded a certificate, up to that revision.
pub const LATEST_CERTIFICATE: &str = "LEFT JOIN LATERAL (
        SELECT certificate_name,certificate_expires_on,
               (certificate_document_id IS NOT NULL) AS certificate_documented
        FROM vendor_reviews review
        WHERE (review.workspace_id,review.vendor_id)=(v.workspace_id,v.vendor_id)
          AND review.vendor_revision<=v.revision AND review.certificate_expires_on IS NOT NULL
        ORDER BY review.reviewed_on DESC,review.id DESC LIMIT 1
    ) certificate ON TRUE";

/// SQL predicate: vendor revision `vendor` is approved or in use, the states whose dates govern
/// work.
fn scheduled(vendor: &str) -> String {
    format!("{vendor}.status IN ('approved','in_use')")
}

/// SQL: the date that governs the review of vendor revision `vendor`, its next review date, or
/// NULL when it has none or the vendor is not approved or in use.
pub fn review_due_on(vendor: &str) -> String {
    format!(
        "CASE WHEN {} THEN {vendor}.next_review_on END",
        scheduled(vendor)
    )
}

/// SQL: the expiry date of the certificate `certificate` of vendor revision `vendor`, or NULL
/// when it has none or the vendor is not approved or in use.
pub fn certificate_due_on(vendor: &str, certificate: &str) -> String {
    format!(
        "CASE WHEN {} THEN {certificate}.certificate_expires_on END",
        scheduled(vendor)
    )
}

/// SQL: the review state of vendor revision `vendor`. `due` is the placeholder of the due-soon
/// window in days, NULL when the deployment sets none.
pub(crate) fn review_state(vendor: &str, due: &str) -> String {
    let on = review_due_on(vendor);
    format!(
        "CASE WHEN {on} IS NULL THEN 'not_scheduled'
              WHEN {overdue} THEN 'overdue'
              WHEN {due}::integer IS NOT NULL AND {on}<={TODAY_UTC}+{due}::integer THEN 'due_soon'
              ELSE 'upcoming' END",
        overdue = date_overdue(&on),
    )
}

/// SQL: the state of the certificate `certificate` of vendor revision `vendor`. A certificate is
/// expired from the day after its expiry date. Offboarding keeps the recorded certificate's state
/// instead of reporting `no_certificate`, while `items()` and `certificate_due_on()` still exclude
/// ended vendors from attention and My work.
pub(crate) fn certificate_state(_vendor: &str, certificate: &str, due: &str) -> String {
    let on = format!("{certificate}.certificate_expires_on");
    format!(
        "CASE WHEN {on} IS NULL THEN 'no_certificate'
              WHEN {expired} THEN 'expired'
              WHEN {due}::integer IS NOT NULL AND {on}<={TODAY_UTC}+{due}::integer THEN 'expiring'
              ELSE 'valid' END",
        expired = date_overdue(&on),
    )
}

/// SQL: one row per vendor fact that needs attention in workspace `$1`, with columns `id`
/// (vendor), `name`, `owner_member_id`, `kind` (`review_overdue`, `review_due_soon`,
/// `certificate_expiring` or `certificate_expired`) and `on_date` (the governing date). `due` is
/// the placeholder of the due-soon window in days.
pub fn items(due: &str) -> String {
    format!(
        "SELECT * FROM (
            SELECT v.vendor_id AS id,v.name,v.owner_member_id,
                   CASE {review} WHEN 'overdue' THEN 'review_overdue' WHEN 'due_soon' THEN 'review_due_soon' END AS kind,
                   v.next_review_on AS on_date
            FROM vendor_current v WHERE v.workspace_id=$1
            UNION ALL
            SELECT v.vendor_id,v.name,v.owner_member_id,
                   CASE {certificate} WHEN 'expired' THEN 'certificate_expired'
                        WHEN 'expiring' THEN 'certificate_expiring' END,
                   certificate.certificate_expires_on
            FROM vendor_current v {LATEST_CERTIFICATE} WHERE v.workspace_id=$1 AND {scheduled}
         ) vendor_attention WHERE kind IS NOT NULL",
        review = review_state("v", due),
        certificate = certificate_state("v", "certificate", due),
        scheduled = scheduled("v"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_state_keeps_ended_vendor_certificate_out_of_attention() {
        let state_sql = certificate_state("v", "certificate", "$2");
        assert!(
            !state_sql.contains("ended"),
            "certificate_state must not erase recorded certificates for ended vendors: {state_sql}"
        );
        assert!(state_sql.contains("certificate.certificate_expires_on"));
        assert!(certificate_due_on("v", "certificate").contains("'approved','in_use'"));
        assert!(items("$2").contains("v.status IN ('approved','in_use')"));
    }
}
