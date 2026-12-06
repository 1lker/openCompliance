use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn offboarding_preserves_recorded_certificate_state_without_triggering_attention() {
    let fx = fixture(Some(30)).await;
    let valid_expiry = fx.today + Days::new(120);
    let expired_expiry = fx.today - Days::new(10);

    // 1. Vendor with a valid recorded certificate keeps `valid` after offboarding.
    let valid_vendor = fx
        .create("offboard-valid", "Beacon Analytics", "internal", "none")
        .await;
    let valid_vendor = fx.tier(&valid_vendor, "no", "no").await;
    let valid_vendor = fx.in_use(&valid_vendor).await;
    let valid_doc = fx.document_version("Beacon SOC 2 Type II").await;
    let (status, reviewed) = fx
        .review(
            &valid_vendor,
            "review-valid",
            json!({
                "certificate": {
                    "name": "SOC 2 Type II",
                    "expiresOn": valid_expiry.to_string(),
                    "document": valid_doc,
                }
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    assert_eq!(reviewed["vendor"]["certificateState"], "valid");

    let ended_valid = fx
        .changed(
            &reviewed["vendor"],
            "offboarding",
            "offboard-valid-end",
            json!({
                "endedOn": fx.today.to_string(),
                "dataDisposition": "deleted",
                "confirmation": "Deletion confirmed by vendor.",
            }),
        )
        .await;
    assert_eq!(ended_valid["status"], "ended");
    assert_eq!(ended_valid["certificateState"], "valid");
    assert_eq!(ended_valid["certificateName"], "SOC 2 Type II");
    assert_eq!(
        ended_valid["certificateExpiresOn"],
        valid_expiry.to_string()
    );

    let detail = fx.read(&ended_valid).await;
    assert_eq!(detail["vendor"]["certificateState"], "valid");
    assert_eq!(
        detail["vendor"]["certificateExpiresOn"],
        valid_expiry.to_string()
    );

    // 2. Vendor with an expired certificate keeps `expired` (never `no_certificate`),
    //    yet stays out of Needs attention and My work once ended.
    let expired_vendor = fx
        .create("offboard-expired", "Legacy Mailer", "internal", "none")
        .await;
    let expired_vendor = fx.tier(&expired_vendor, "no", "no").await;
    let expired_vendor = fx.in_use(&expired_vendor).await;
    let expired_doc = fx.document_version("Legacy ISO 27001").await;
    let (status, reviewed_expired) = fx
        .review(
            &expired_vendor,
            "review-expired",
            json!({
                "certificate": {
                    "name": "ISO/IEC 27001",
                    "expiresOn": expired_expiry.to_string(),
                    "document": expired_doc,
                }
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed_expired}");
    assert_eq!(reviewed_expired["vendor"]["certificateState"], "expired");

    let ended_expired = fx
        .changed(
            &reviewed_expired["vendor"],
            "offboarding",
            "offboard-expired-end",
            json!({
                "endedOn": fx.today.to_string(),
                "dataDisposition": "returned",
                "confirmation": "Archive returned and wiped.",
            }),
        )
        .await;
    assert_eq!(ended_expired["status"], "ended");
    assert_eq!(ended_expired["certificateState"], "expired");
    assert_eq!(
        ended_expired["certificateExpiresOn"],
        expired_expiry.to_string()
    );

    // 3. Vendor with no certificate still reports `no_certificate` after offboarding.
    let uncertified = fx
        .create("offboard-none", "Plain Archive", "none", "none")
        .await;
    let ended_none = fx
        .changed(
            &uncertified,
            "offboarding",
            "offboard-none-end",
            json!({
                "endedOn": fx.today.to_string(),
                "dataDisposition": "deleted",
                "confirmation": "Account closed.",
            }),
        )
        .await;
    assert_eq!(ended_none["status"], "ended");
    assert_eq!(ended_none["certificateState"], "no_certificate");
    assert!(ended_none["certificateExpiresOn"].is_null());

    // Ended vendors never appear in Needs attention or My work.
    let groups = fx.attention().await;
    assert!(
        !group_ids(&groups, "vendorCertificatesExpired")
            .contains(&ended_expired["id"].as_str().unwrap().to_owned()),
        "{groups}"
    );
    assert!(
        !group_ids(&groups, "vendorCertificatesExpiring")
            .contains(&ended_valid["id"].as_str().unwrap().to_owned()),
        "{groups}"
    );
    assert!(fx.my_work_kinds(&ended_expired).await.is_empty());
    assert!(fx.my_work_kinds(&ended_valid).await.is_empty());
}
