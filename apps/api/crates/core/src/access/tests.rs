use axum::http::{HeaderValue, header};

use super::*;

#[test]
fn https_uses_a_host_only_secure_cookie() {
    let policy = AccessPolicy::new("https://evidence.example", false, false).unwrap();
    let [(_, cookie)] = policy.cookie("value", 60);
    assert_eq!(
        cookie.to_str().unwrap(),
        "__Host-oc_session=value; Path=/; Max-Age=60; HttpOnly; SameSite=Strict; Secure"
    );
    assert!(cookie.is_sensitive());

    let mut headers = HeaderMap::new();
    headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://evidence.example"),
    );
    assert!(policy.require_origin(&headers).is_ok());
    headers.append(
        header::ORIGIN,
        HeaderValue::from_static("https://evidence.example"),
    );
    assert!(policy.require_origin(&headers).is_err());
}

#[test]
fn insecure_origins_and_unseeded_public_demos_are_rejected() {
    assert!(AccessPolicy::new("http://evidence.example", false, false).is_err());
    assert!(AccessPolicy::new("https://evidence.example/path", false, false).is_err());
    assert!(AccessPolicy::new("https://evidence.example", true, true).is_err());
    assert!(AccessPolicy::new("http://127.0.0.1:3000", false, true).is_err());
    assert!(AccessPolicy::new("http://127.0.0.1:3000", true, true).is_ok());
}

#[test]
fn a_hosted_public_demo_needs_https_and_the_sample_data() {
    let hosted = |origin, seed_demo, public_demo| {
        AccessPolicy::with_demo(origin, seed_demo, public_demo, true)
    };
    let policy = hosted("https://demo.example", true, true).unwrap();
    assert!(policy.public_demo);
    assert!(policy.secure());
    assert!(hosted("http://127.0.0.1:3000", true, true).is_ok());
    // Never without the sample data, never over plain HTTP, never outside the public demo.
    assert!(hosted("https://demo.example", false, true).is_err());
    assert!(hosted("http://demo.example", true, true).is_err());
    assert!(hosted("https://demo.example", true, false).is_err());
    assert!(hosted("http://127.0.0.1:3000", false, false).is_err());
}

#[test]
fn risk_read_scope_limits_non_managers_to_owned_risks_and_refuses_external_roles() {
    let manager = Member::new("ws", "mgr", Role::Operator, &[Preset::ComplianceManager]);
    assert_eq!(manager.risk_read_scope().unwrap(), RiskReadScope::Workspace);
    assert!(manager.has_approval());
    assert!(manager.reads_workspace_vendors());
    assert!(!manager.exception_approval_scope());

    let approver = Member::new("ws", "apr", Role::Operator, &[Preset::Approver]);
    assert_eq!(
        approver.risk_read_scope().unwrap(),
        RiskReadScope::OwnedOrAcceptance("apr")
    );
    assert!(approver.has_approval());
    assert!(approver.reads_workspace_vendors());
    assert!(approver.exception_approval_scope());
    assert!(!approver.is_operator());

    for (member_id, preset) in [
        ("owner", Preset::ControlOwner),
        ("contrib", Preset::Contributor),
        ("admin", Preset::Administrator),
    ] {
        let member = Member::new("ws", member_id, Role::Operator, &[preset]);
        assert_eq!(
            member.risk_read_scope().unwrap(),
            RiskReadScope::Owned(member_id)
        );
        assert!(!member.has_approval());
        assert!(!member.exception_approval_scope());
    }

    for role in [Role::Reviewer, Role::Tester, Role::Participant] {
        let external = Member::new("ws", "ext", role, &[]);
        assert!(external.risk_read_scope().is_err());
        assert!(!external.has_approval());
        assert!(!external.reads_workspace_vendors());
        assert!(!external.exception_approval_scope());
        assert!(!external.has_workspace_administration());
        assert!(!external.reads_uploaded_documents());
        assert!(!external.reads_workspace_checks());
        assert!(!external.reads_people_records());
        assert!(!external.reads_activity_log());
    }
}

#[test]
fn retention_read_scope_distinguishes_compliance_manager_from_administrator() {
    let manager = Member::new("ws", "mgr", Role::Operator, &[Preset::ComplianceManager]);
    assert!(manager.has_privacy());
    assert!(!manager.has_workspace_administration());
    assert!(manager.reads_workspace_checks());
    assert!(manager.reads_uploaded_documents());
    assert!(!manager.reads_people_records());
    assert!(!manager.reads_activity_log());

    let admin = Member::new("ws", "adm", Role::Operator, &[Preset::Administrator]);
    assert!(!admin.has_privacy());
    assert!(admin.has_workspace_administration());
    assert!(!admin.reads_workspace_checks());
    assert!(!admin.reads_uploaded_documents());
    assert!(admin.reads_people_records());
    assert!(admin.reads_activity_log());

    let both = Member::new(
        "ws",
        "both",
        Role::Operator,
        &[Preset::Administrator, Preset::ComplianceManager],
    );
    assert!(both.has_privacy());
    assert!(both.has_workspace_administration());
    assert!(both.reads_workspace_checks());
    assert!(both.reads_uploaded_documents());
    assert!(both.reads_people_records());
    assert!(both.reads_activity_log());
}
