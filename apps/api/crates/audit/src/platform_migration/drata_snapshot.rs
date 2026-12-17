pub use open_compliance_parsers::platform_migration::drata_snapshot::*;

/// Deterministic recorded Drata Public API v2 snapshot builders for unit, router, and DB tests.
///
/// All records are synthetic fixtures constructed strictly from Drata's published Public API v2
/// OpenAPI `3.0.0` reference (`https://developers.drata.com/openapi/reference/v2/overview/` and
/// `https://developers.drata.com/page-data/openapi/reference/v2/overview/page-data.json`); no live
/// Drata account or real customer data is used.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use serde_json::json;

    use crate::{evidence_store, platform_migration::test_support::build_tar_gz};

    use super::DRATA_SNAPSHOT_JSON_NAME;

    /// Synthetic control IDs in [`recorded_drata_v2_bundle`].
    pub const DRATA_CTRL_ACCESS_ID: u64 = 501;
    pub const DRATA_CTRL_ARCHIVED_ID: u64 = 502;
    /// Synthetic evidence IDs in [`recorded_drata_v2_bundle`].
    pub const DRATA_EV_VALID_ID: u64 = 701;
    pub const DRATA_EV_OUTSIDE_BEFORE_ID: u64 = 702;
    pub const DRATA_EV_OUTSIDE_UNTIL_ID: u64 = 703;
    pub const DRATA_EV_URL_ID: u64 = 704;
    pub const DRATA_EV_XLSX_ID: u64 = 705;
    pub const DRATA_EV_MISSING_FILE_ID: u64 = 706;
    pub const DRATA_EV_OVERSIZED_ID: u64 = 707;
    /// Synthetic policy IDs in [`recorded_drata_v2_bundle`].
    pub const DRATA_POLICY_BUILDER_ID: u64 = 301;
    pub const DRATA_POLICY_UPLOADED_ID: u64 = 302;
    /// Synthetic monitoring test IDs (`testId`, workspace-scoped) in [`recorded_drata_v2_bundle`].
    pub const DRATA_TEST_PASSED_ID: u64 = 9001;
    pub const DRATA_TEST_FAILED_ID: u64 = 9002;

    /// Builds a comprehensive recorded Drata Public API v2 `.tar.gz` snapshot bundle covering:
    /// - Shipped framework matches (`SOC_2` -> `aicpa-soc2-security`, `ISO270012022` -> `iso-iec-27001`),
    ///   section requirement (`CC6`), unmapped code (`PI1.2`), and unmapped framework (`HIPAA`).
    /// - Active (`DCF-1002`) and archived/excluded (`DCF-1099`) controls, multi-owner warning,
    ///   unresolved owner email fallback, and unsupported control fields (`customFields`, `topics`).
    /// - Valid `S3_FILE` PDF with backdated `filedAt` governing over `createdAt`, outside-period
    ///   evidence (before `periodFrom` and at half-open `periodUntil`), non-`S3_FILE` (`URL`)
    ///   artifact, invalid `.xlsx` file, missing bundled file, and oversized (> 8 MiB) PDF.
    /// - `BUILDER` policy converted from HTML to plain-text draft + `policy_control_link`, and
    ///   unsupported `UPLOADED` binary-only policy with skipped link.
    /// - `PASSED` and `FAILED` Drata monitoring tests + `isReady: true` flags + `ACTIVE` audit
    ///   recorded strictly as `no_inferred_pass` provenance (never creating passing checks).
    /// - Out-of-scope Drata entity (`vendor`).
    pub fn recorded_drata_v2_bundle() -> Vec<u8> {
        let valid_pdf = b"%PDF-1.7\n% Northwind synthetic Drata Q3 2026 access review sign-off\n";
        let q1_pdf = b"%PDF-1.7\n% Northwind synthetic Drata Q1 2026 historical access review\n";
        let q4_txt = b"Northwind synthetic Q4 boundary evidence dated 2026-10-01\n";
        let fake_xlsx = b"PK\x03\x04synthetic-xlsx-not-allowed-in-evidence-store";
        let mut oversized_pdf = b"%PDF-1.7\n".to_vec();
        oversized_pdf.resize(evidence_store::MAX_OBJECT_BYTES + 9, b'0');

        let valid_path = "files/evidence/701/8001_v1_q3-access-review.pdf";
        let q1_path = "files/evidence/702/8002_v1_q1-access-review.pdf";
        let q4_path = "files/evidence/703/8003_v1_q4-boundary.txt";
        let xlsx_path = "files/evidence/705/8005_v1_access-matrix.xlsx";
        let missing_path = "files/evidence/706/8006_v1_missing-signoff.pdf";
        let oversized_path = "files/evidence/707/8007_v1_oversized-export.pdf";

        let snapshot = json!({
            "schemaVersion": 1,
            "sourcePlatform": "drata",
            "apiVersion": "v2",
            "apiBaseUrl": "https://public-api.drata.com/public/v2",
            "capturedAt": "2026-09-15T12:00:00Z",
            "workspace": {
                "id": 101,
                "name": "Northwind Security Program",
                "primary": true
            },
            "users": [
                {
                    "id": 1,
                    "email": "priya@northwind.example",
                    "firstName": "Priya",
                    "lastName": "Shah"
                },
                {
                    "id": 2,
                    "email": "former-owner@northwind.example",
                    "firstName": "Alex",
                    "lastName": "Rivera"
                }
            ],
            "frameworks": [
                {
                    "id": 10,
                    "tag": "SOC_2",
                    "slug": "soc-2",
                    "name": "SOC 2",
                    "description": "AICPA Trust Services Criteria",
                    "isEnabled": true,
                    "isReady": true,
                    "numInScopeControls": 2,
                    "numInScopeRequirements": 3,
                    "numReadyInScopeRequirements": 3,
                    "requirements": [
                        {
                            "id": 1001,
                            "code": "CC6.1",
                            "name": "Logical access controls",
                            "controlIds": [DRATA_CTRL_ACCESS_ID]
                        },
                        {
                            "id": 1002,
                            "code": "CC6",
                            "name": "Logical and physical access section",
                            "controlIds": [DRATA_CTRL_ACCESS_ID]
                        },
                        {
                            "id": 1003,
                            "code": "PI1.2",
                            "name": "Processing integrity outside security scope",
                            "controlIds": [DRATA_CTRL_ACCESS_ID]
                        }
                    ]
                },
                {
                    "id": 11,
                    "tag": "ISO270012022",
                    "slug": "iso-27001-2022",
                    "name": "ISO/IEC 27001:2022",
                    "isEnabled": true,
                    "isReady": false,
                    "requirements": [
                        {
                            "id": 1101,
                            "code": "A.5.15",
                            "name": "Access control",
                            "controlIds": [DRATA_CTRL_ACCESS_ID]
                        }
                    ]
                },
                {
                    "id": 12,
                    "tag": "HIPAA",
                    "slug": "hipaa",
                    "name": "HIPAA",
                    "isEnabled": true,
                    "isReady": false,
                    "requirements": [
                        {
                            "id": 1201,
                            "code": "164.312(a)(1)",
                            "name": "Access control",
                            "controlIds": [DRATA_CTRL_ACCESS_ID]
                        }
                    ]
                }
            ],
            "controls": [
                {
                    "id": DRATA_CTRL_ACCESS_ID,
                    "code": "DCF-1002",
                    "slug": "quarterly-production-access-review",
                    "controlTemplateId": 1002,
                    "name": "Quarterly production access review",
                    "description": "Review privileged production accounts every quarter and remove stale access.",
                    "activity": "Production IAM and database access review",
                    "question": "Are privileged production accounts reviewed quarterly?",
                    "archivedAt": null,
                    "rationale": null,
                    "createdAt": "2026-01-10T09:00:00Z",
                    "updatedAt": "2026-08-15T12:00:00Z",
                    "owners": {
                        "data": [
                            { "id": 1, "email": "priya@northwind.example" },
                            { "id": 2, "email": "former-owner@northwind.example" }
                        ],
                        "totalCount": 2
                    },
                    "requirements": [
                        { "id": 1001, "name": "CC6.1", "frameworkId": 10 },
                        { "id": 1101, "name": "A.5.15", "frameworkId": 11 }
                    ],
                    "evidenceIds": {
                        "validExternalEvidenceIds": [
                            DRATA_EV_VALID_ID,
                            DRATA_EV_OUTSIDE_BEFORE_ID,
                            DRATA_EV_OUTSIDE_UNTIL_ID,
                            DRATA_EV_URL_ID,
                            DRATA_EV_XLSX_ID,
                            DRATA_EV_MISSING_FILE_ID,
                            DRATA_EV_OVERSIZED_ID
                        ],
                        "invalidExternalEvidenceIds": [],
                        "validReportIds": [],
                        "invalidReportIds": []
                    },
                    "testIds": {
                        "passing": [DRATA_TEST_PASSED_ID],
                        "failing": [DRATA_TEST_FAILED_ID],
                        "monitored": [DRATA_TEST_PASSED_ID, DRATA_TEST_FAILED_ID]
                    },
                    "flags": {
                        "hasEvidence": true,
                        "hasPolicy": true,
                        "isReady": true,
                        "hasTicket": false,
                        "hasOwner": true,
                        "isMonitored": true
                    },
                    "frameworkTags": ["SOC_2", "ISO270012022"],
                    "topics": ["SECURITY"],
                    "customFields": [{ "name": "tier", "value": "tier-1" }]
                },
                {
                    "id": DRATA_CTRL_ARCHIVED_ID,
                    "code": "DCF-1099",
                    "slug": "legacy-vpn-token-rotation",
                    "controlTemplateId": null,
                    "name": "Legacy VPN token rotation",
                    "description": "Rotate hardware VPN tokens for legacy bastion hosts.",
                    "archivedAt": "2026-05-01T00:00:00Z",
                    "rationale": "Superseded by SSO zero-trust proxy.",
                    "createdAt": "2025-01-05T09:00:00Z",
                    "updatedAt": "2026-05-01T00:00:00Z",
                    "owners": {
                        "data": [
                            { "id": 2, "email": "former-owner@northwind.example" }
                        ],
                        "totalCount": 1
                    },
                    "flags": {
                        "hasEvidence": false,
                        "hasPolicy": false,
                        "isReady": false
                    }
                }
            ],
            "evidence": [
                {
                    "id": DRATA_EV_VALID_ID,
                    "name": "Q3 production access review sign-off",
                    "evidenceTemplateCode": "REQ-12",
                    "renewalDate": "2026-11-15",
                    "renewalScheduleType": "THREE_MONTHS",
                    "status": "READY",
                    "createdAt": "2026-08-20T09:00:00Z",
                    "owners": {
                        "data": [{ "id": 1, "email": "priya@northwind.example" }],
                        "totalCount": 1
                    },
                    "controls": {
                        "data": [{ "id": DRATA_CTRL_ACCESS_ID, "code": "DCF-1002", "name": "Quarterly production access review" }],
                        "totalCount": 1
                    },
                    "artifacts": {
                        "data": [
                            {
                                "id": 8001,
                                "artifactVersion": 1,
                                "artifactType": "S3_FILE",
                                "artifactName": "q3-access-review",
                                "extension": "pdf",
                                "filedAt": "2026-08-15T14:30:00Z",
                                "createdAt": "2026-08-20T09:00:00Z",
                                "archivedAt": null,
                                "bundlePath": valid_path,
                                "sha256": evidence_store::sha256(valid_pdf),
                                "sizeBytes": valid_pdf.len()
                            }
                        ],
                        "totalCount": 1
                    }
                },
                {
                    "id": DRATA_EV_OUTSIDE_BEFORE_ID,
                    "name": "Q1 historical access review",
                    "status": "EXPIRED",
                    "createdAt": "2026-03-10T10:00:00Z",
                    "controls": {
                        "data": [{ "id": DRATA_CTRL_ACCESS_ID }],
                        "totalCount": 1
                    },
                    "artifacts": {
                        "data": [
                            {
                                "id": 8002,
                                "artifactVersion": 1,
                                "artifactType": "S3_FILE",
                                "artifactName": "q1-access-review",
                                "extension": "pdf",
                                "filedAt": "2026-03-10T10:00:00Z",
                                "createdAt": "2026-03-10T10:00:00Z",
                                "bundlePath": q1_path,
                                "sha256": evidence_store::sha256(q1_pdf),
                                "sizeBytes": q1_pdf.len()
                            }
                        ],
                        "totalCount": 1
                    }
                },
                {
                    "id": DRATA_EV_OUTSIDE_UNTIL_ID,
                    "name": "Q4 access review boundary check",
                    "status": "READY",
                    "createdAt": "2026-10-01T00:00:00Z",
                    "controls": {
                        "data": [{ "id": DRATA_CTRL_ACCESS_ID }],
                        "totalCount": 1
                    },
                    "artifacts": {
                        "data": [
                            {
                                "id": 8003,
                                "artifactVersion": 1,
                                "artifactType": "S3_FILE",
                                "artifactName": "q4-boundary",
                                "extension": "txt",
                                "filedAt": "2026-10-01T00:00:00Z",
                                "createdAt": "2026-10-01T00:00:00Z",
                                "bundlePath": q4_path,
                                "sha256": evidence_store::sha256(q4_txt),
                                "sizeBytes": q4_txt.len()
                            }
                        ],
                        "totalCount": 1
                    }
                },
                {
                    "id": DRATA_EV_URL_ID,
                    "name": "External ticket link evidence",
                    "status": "READY",
                    "createdAt": "2026-08-18T12:00:00Z",
                    "controls": {
                        "data": [{ "id": DRATA_CTRL_ACCESS_ID }],
                        "totalCount": 1
                    },
                    "artifacts": {
                        "data": [
                            {
                                "id": 8004,
                                "artifactVersion": 1,
                                "artifactType": "URL",
                                "artifactName": "jira-access-ticket",
                                "filedAt": "2026-08-18T12:00:00Z",
                                "createdAt": "2026-08-18T12:00:00Z"
                            }
                        ],
                        "totalCount": 1
                    }
                },
                {
                    "id": DRATA_EV_XLSX_ID,
                    "name": "Spreadsheet access matrix",
                    "status": "READY",
                    "createdAt": "2026-08-19T12:00:00Z",
                    "controls": {
                        "data": [{ "id": DRATA_CTRL_ACCESS_ID }],
                        "totalCount": 1
                    },
                    "artifacts": {
                        "data": [
                            {
                                "id": 8005,
                                "artifactVersion": 1,
                                "artifactType": "S3_FILE",
                                "artifactName": "access-matrix",
                                "extension": "xlsx",
                                "filedAt": "2026-08-19T12:00:00Z",
                                "createdAt": "2026-08-19T12:00:00Z",
                                "bundlePath": xlsx_path,
                                "sha256": evidence_store::sha256(fake_xlsx),
                                "sizeBytes": fake_xlsx.len()
                            }
                        ],
                        "totalCount": 1
                    }
                },
                {
                    "id": DRATA_EV_MISSING_FILE_ID,
                    "name": "Missing bundle artifact",
                    "status": "READY",
                    "createdAt": "2026-08-21T12:00:00Z",
                    "controls": {
                        "data": [{ "id": DRATA_CTRL_ACCESS_ID }],
                        "totalCount": 1
                    },
                    "artifacts": {
                        "data": [
                            {
                                "id": 8006,
                                "artifactVersion": 1,
                                "artifactType": "S3_FILE",
                                "artifactName": "missing-signoff",
                                "extension": "pdf",
                                "filedAt": "2026-08-21T12:00:00Z",
                                "createdAt": "2026-08-21T12:00:00Z",
                                "bundlePath": missing_path
                            }
                        ],
                        "totalCount": 1
                    }
                },
                {
                    "id": DRATA_EV_OVERSIZED_ID,
                    "name": "Oversized audit export",
                    "status": "READY",
                    "createdAt": "2026-08-22T12:00:00Z",
                    "controls": {
                        "data": [{ "id": DRATA_CTRL_ACCESS_ID }],
                        "totalCount": 1
                    },
                    "artifacts": {
                        "data": [
                            {
                                "id": 8007,
                                "artifactVersion": 1,
                                "artifactType": "S3_FILE",
                                "artifactName": "oversized-export",
                                "extension": "pdf",
                                "filedAt": "2026-08-22T12:00:00Z",
                                "createdAt": "2026-08-22T12:00:00Z",
                                "bundlePath": oversized_path,
                                "sizeBytes": oversized_pdf.len()
                            }
                        ],
                        "totalCount": 1
                    }
                }
            ],
            "policies": [
                {
                    "id": DRATA_POLICY_BUILDER_ID,
                    "name": "Access Control Policy",
                    "status": "ACTIVE",
                    "currentVersionId": 3011,
                    "owner": { "id": 1, "email": "priya@northwind.example" },
                    "controls": [
                        { "id": DRATA_CTRL_ACCESS_ID, "code": "DCF-1002", "name": "Quarterly production access review" }
                    ],
                    "controlsExpanded": true,
                    "versions": [
                        {
                            "id": 3011,
                            "version": 1,
                            "subVersion": 0,
                            "current": true,
                            "type": "BUILDER",
                            "policyVersionStatus": "PUBLISHED",
                            "approvedAt": "2026-08-01T11:00:00Z",
                            "publishedAt": "2026-08-01T12:00:00Z",
                            "renewalDate": "2027-08-01",
                            "htmlContent": "<h1>Access Control Policy</h1><p>Production systems require least-privilege access and quarterly access review.</p>"
                        }
                    ]
                },
                {
                    "id": DRATA_POLICY_UPLOADED_ID,
                    "name": "Uploaded Security Handbook",
                    "status": "ACTIVE",
                    "currentVersionId": 3021,
                    "owner": { "id": 1, "email": "priya@northwind.example" },
                    "controls": [
                        { "id": DRATA_CTRL_ACCESS_ID, "code": "DCF-1002", "name": "Quarterly production access review" }
                    ],
                    "controlsExpanded": true,
                    "versions": [
                        {
                            "id": 3021,
                            "version": 1,
                            "subVersion": 0,
                            "current": true,
                            "type": "UPLOADED",
                            "policyVersionStatus": "PUBLISHED",
                            "publishedAt": "2026-08-02T12:00:00Z",
                            "originalFileName": "security-handbook.pdf"
                        }
                    ]
                }
            ],
            "monitoringTests": [
                {
                    "testId": DRATA_TEST_PASSED_ID,
                    "id": 99001,
                    "name": "MFA enabled on production IdP accounts",
                    "description": "Verifies MFA enforcement on identity provider accounts.",
                    "checkResultStatus": "PASSED",
                    "checkStatus": "ENABLED",
                    "testSource": "DRATA",
                    "draft": false,
                    "lastPassedAt": "2026-09-14T23:00:00Z",
                    "controls": [
                        { "id": DRATA_CTRL_ACCESS_ID, "code": "DCF-1002", "name": "Quarterly production access review" }
                    ]
                },
                {
                    "testId": DRATA_TEST_FAILED_ID,
                    "id": 99002,
                    "name": "Production database encryption at rest",
                    "description": "Verifies storage encryption on production databases.",
                    "checkResultStatus": "FAILED",
                    "checkStatus": "ENABLED",
                    "testSource": "DRATA",
                    "draft": false,
                    "failedSince": "2026-09-10T04:00:00Z",
                    "controls": [
                        { "id": DRATA_CTRL_ACCESS_ID, "code": "DCF-1002", "name": "Quarterly production access review" }
                    ]
                }
            ],
            "audits": [
                {
                    "id": "a1b2c3d4-0000-4000-8000-000000000001",
                    "frameworkType": "SOC_2_TYPE_2",
                    "startDate": "2026-07-01",
                    "endDate": "2026-09-30",
                    "status": "ACTIVE"
                }
            ],
            "unsupportedEntities": [
                {
                    "entityType": "vendor",
                    "id": "4001",
                    "name": "Acme Cloud Infrastructure",
                    "detail": "Drata vendor register records are outside v1 migration scope."
                }
            ]
        });

        let json_bytes = serde_json::to_vec_pretty(&snapshot).expect("serialize drata fixture");
        build_tar_gz(&[
            (DRATA_SNAPSHOT_JSON_NAME, &json_bytes),
            (valid_path, valid_pdf),
            (q1_path, q1_pdf),
            (q4_path, q4_txt),
            (xlsx_path, fake_xlsx),
            (oversized_path, &oversized_pdf),
        ])
    }

    /// Builds a minimal standalone JSON Drata API v2 snapshot (no `.tar.gz` binary files) with one
    /// control, one shipped framework mapping, one inline `BUILDER` policy, and one `PASSED`
    /// monitoring test (provenance only).
    pub fn recorded_drata_v2_json() -> Vec<u8> {
        let snapshot = json!({
            "schemaVersion": 1,
            "sourcePlatform": "drata",
            "apiVersion": "v2",
            "apiBaseUrl": "https://public-api.drata.com/public/v2",
            "capturedAt": "2026-09-15T12:00:00Z",
            "workspace": {
                "id": 101,
                "name": "Northwind Security Program",
                "primary": true
            },
            "users": [
                { "id": 1, "email": "priya@northwind.example", "firstName": "Priya", "lastName": "Shah" }
            ],
            "frameworks": [
                {
                    "id": 10,
                    "tag": "SOC_2",
                    "slug": "soc-2",
                    "name": "SOC 2",
                    "isEnabled": true,
                    "isReady": false,
                    "requirements": [
                        {
                            "id": 1001,
                            "code": "CC6.1",
                            "name": "Logical access controls",
                            "controlIds": [DRATA_CTRL_ACCESS_ID]
                        }
                    ]
                }
            ],
            "controls": [
                {
                    "id": DRATA_CTRL_ACCESS_ID,
                    "code": "DCF-1002",
                    "name": "Quarterly production access review",
                    "description": "Review privileged production accounts every quarter.",
                    "owners": {
                        "data": [{ "id": 1, "email": "priya@northwind.example" }],
                        "totalCount": 1
                    },
                    "flags": { "isReady": true }
                }
            ],
            "policies": [
                {
                    "id": DRATA_POLICY_BUILDER_ID,
                    "name": "Access Control Policy",
                    "status": "ACTIVE",
                    "currentVersionId": 3011,
                    "owner": { "id": 1, "email": "priya@northwind.example" },
                    "controls": [{ "id": DRATA_CTRL_ACCESS_ID, "code": "DCF-1002" }],
                    "controlsExpanded": true,
                    "versions": [
                        {
                            "id": 3011,
                            "version": 1,
                            "subVersion": 0,
                            "current": true,
                            "type": "BUILDER",
                            "policyVersionStatus": "PUBLISHED",
                            "publishedAt": "2026-08-01T12:00:00Z",
                            "htmlContent": "<h1>Access Control Policy</h1><p>Least-privilege production access.</p>"
                        }
                    ]
                }
            ],
            "monitoringTests": [
                {
                    "testId": DRATA_TEST_PASSED_ID,
                    "name": "MFA enabled on production IdP accounts",
                    "checkResultStatus": "PASSED",
                    "checkStatus": "ENABLED",
                    "testSource": "DRATA",
                    "draft": false,
                    "controls": [{ "id": DRATA_CTRL_ACCESS_ID }]
                }
            ]
        });
        serde_json::to_vec_pretty(&snapshot).expect("serialize drata json fixture")
    }

    /// Builds a minimal Drata `.tar.gz` bundle for incremental re-import testing: when
    /// `include_v2_artifact` is `true`, adds a second `S3_FILE` version (`artifactVersion: 2`)
    /// on the same Drata evidence/artifact while reusing control/document/v1/policy identically.
    pub fn build_minimal_drata_update_bundle(include_v2_artifact: bool) -> Vec<u8> {
        let v1_pdf = b"%PDF-1.7\n% Northwind synthetic Drata Q3 2026 access review sign-off\n";
        let v2_pdf = b"%PDF-1.7\n% Northwind synthetic Drata Q3 2026 access review sign-off v2\n";
        let v1_path = "files/evidence/701/8001_v1_q3-access-review.pdf";
        let v2_path = "files/evidence/701/8001_v2_q3-access-review-v2.pdf";

        let mut artifacts = vec![json!({
            "id": 8001,
            "artifactVersion": 1,
            "artifactType": "S3_FILE",
            "artifactName": "q3-access-review",
            "extension": "pdf",
            "filedAt": "2026-08-15T14:30:00Z",
            "createdAt": "2026-08-20T09:00:00Z",
            "bundlePath": v1_path,
            "sha256": evidence_store::sha256(v1_pdf),
            "sizeBytes": v1_pdf.len()
        })];
        if include_v2_artifact {
            artifacts.push(json!({
                "id": 8001,
                "artifactVersion": 2,
                "artifactType": "S3_FILE",
                "artifactName": "q3-access-review-v2",
                "extension": "pdf",
                "filedAt": "2026-09-10T10:00:00Z",
                "createdAt": "2026-09-10T10:00:00Z",
                "bundlePath": v2_path,
                "sha256": evidence_store::sha256(v2_pdf),
                "sizeBytes": v2_pdf.len()
            }));
        }

        let snapshot = json!({
            "schemaVersion": 1,
            "sourcePlatform": "drata",
            "apiVersion": "v2",
            "apiBaseUrl": "https://public-api.drata.com/public/v2",
            "capturedAt": if include_v2_artifact { "2026-09-15T12:00:00Z" } else { "2026-08-25T12:00:00Z" },
            "workspace": {
                "id": 101,
                "name": "Northwind Security Program",
                "primary": true
            },
            "users": [
                { "id": 1, "email": "priya@northwind.example", "firstName": "Priya", "lastName": "Shah" }
            ],
            "controls": [
                {
                    "id": DRATA_CTRL_ACCESS_ID,
                    "code": "DCF-1002",
                    "name": "Quarterly production access review",
                    "description": "Review privileged production accounts every quarter.",
                    "owners": {
                        "data": [{ "id": 1, "email": "priya@northwind.example" }],
                        "totalCount": 1
                    },
                    "evidenceIds": {
                        "validExternalEvidenceIds": [DRATA_EV_VALID_ID]
                    }
                }
            ],
            "evidence": [
                {
                    "id": DRATA_EV_VALID_ID,
                    "name": "Q3 production access review sign-off",
                    "controls": {
                        "data": [{ "id": DRATA_CTRL_ACCESS_ID }],
                        "totalCount": 1
                    },
                    "artifacts": {
                        "data": artifacts,
                        "totalCount": if include_v2_artifact { 2 } else { 1 }
                    }
                }
            ],
            "policies": [
                {
                    "id": DRATA_POLICY_BUILDER_ID,
                    "name": "Access Control Policy",
                    "status": "ACTIVE",
                    "currentVersionId": 3011,
                    "owner": { "id": 1, "email": "priya@northwind.example" },
                    "controls": [{ "id": DRATA_CTRL_ACCESS_ID }],
                    "controlsExpanded": true,
                    "versions": [
                        {
                            "id": 3011,
                            "version": 1,
                            "subVersion": 0,
                            "current": true,
                            "type": "BUILDER",
                            "policyVersionStatus": "PUBLISHED",
                            "publishedAt": "2026-08-01T12:00:00Z",
                            "htmlContent": "<h1>Access Control Policy</h1><p>Least-privilege production access.</p>"
                        }
                    ]
                }
            ]
        });

        let json_bytes = serde_json::to_vec_pretty(&snapshot).expect("serialize update fixture");
        let mut entries: Vec<(&str, &[u8])> =
            vec![(DRATA_SNAPSHOT_JSON_NAME, &json_bytes), (v1_path, v1_pdf)];
        if include_v2_artifact {
            entries.push((v2_path, v2_pdf));
        }
        build_tar_gz(&entries)
    }
}
