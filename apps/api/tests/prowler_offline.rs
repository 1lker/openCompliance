use std::{fs, process::Command};

use serde_json::json;
use sha2::{Digest, Sha256};

#[test]
fn verifies_report_fields_and_rejects_changed_source_or_verdict() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.json");
    let receipt = dir.path().join("attachment.json");
    let account = "111122223333";
    let resource = format!("arn:aws:s3:us-east-1:{account}:account");
    let check = "s3_account_level_public_access_blocks";
    let input = json!([{
        "class_uid":2004, "status":"New", "status_id":1, "status_code":"FAIL", "time":0,
        "cloud":{"provider":"aws","account":{"uid":account}},
        "metadata":{"event_code":check,"product":{"uid":"prowler","version":"5.53.0"}},
        "resources":[{"uid":resource}]
    }])
    .to_string();
    let mut attachment = json!({"evidence":{
        "sourceDigest":format!("sha256:{:x}",Sha256::digest(input.as_bytes())),
        "scannerVersion":"5.53.0","accountId":account,"checkId":check,"resourceId":resource,
        "observedAt":"1970-01-01T00:00:00Z","reportedVerdict":"fail"
    }});
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_open-compliance-api"))
            .arg("verify-prowler-evidence")
            .arg(&receipt)
            .arg(&source)
            .env_remove("DATABASE_URL")
            .env_remove("DATABASE_URL_FILE")
            .output()
            .unwrap()
    };
    fs::write(&receipt, attachment.to_string()).unwrap();
    fs::write(&source, &input).unwrap();
    let verified = run();
    assert!(verified.status.success());
    let output: serde_json::Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(
        output,
        json!({"sourceVerified":true,"reportedVerdict":"fail"})
    );
    fs::write(&source, format!("{input}\n")).unwrap();
    assert!(!run().status.success());
    fs::write(&source, input).unwrap();
    attachment["evidence"]["reportedVerdict"] = json!("pass");
    fs::write(&receipt, attachment.to_string()).unwrap();
    assert!(!run().status.success());
}
