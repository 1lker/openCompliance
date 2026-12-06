import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";

/**
 * Deterministic synthetic Drata Public API v2 snapshot fixture for IAN-437 tests and live UI verification.
 * Built solely from Drata's published Public API v2 OpenAPI 3.0.0 specification:
 * - https://developers.drata.com/openapi/reference/v2/overview/
 * - https://developers.drata.com/openapi/reference/v2/tag/Frameworks/
 * - https://developers.drata.com/openapi/reference/v2/tag/Controls/
 * - https://developers.drata.com/openapi/reference/v2/tag/Evidence/
 * - https://developers.drata.com/openapi/reference/v2/tag/Policies/
 * - https://developers.drata.com/openapi/reference/v2/tag/Monitoring-Tests/
 * - https://developers.drata.com/openapi/reference/v2/tag/Audits/
 * Never connects to a live Drata account and carries zero credentials or signed URLs.
 */

export const DRATA_FIXTURE_IDS = {
  workspace: 101,
  controls: {
    accessReview: 501,
    archivedVpn: 502,
  },
  evidence: {
    validInPeriod: 701,
    outsideBeforePeriod: 702,
    outsideOnUntilBoundary: 703,
    externalUrlArtifact: 704,
    disallowedXlsx: 705,
    missingFile: 706,
  },
  artifacts: {
    validInPeriod: 8001,
    outsideBeforePeriod: 8002,
    outsideOnUntilBoundary: 8003,
    externalUrlArtifact: 8004,
    disallowedXlsx: 8005,
    missingFile: 8006,
  },
  policies: {
    builderPolicy: 301,
    builderVersion: 3011,
    uploadedPolicy: 302,
    uploadedVersion: 3021,
  },
  monitoringTests: {
    passedMfa: 9001,
    failedDbEncryption: 9002,
  },
  audit: "a1b2c3d4-0000-4000-8000-000000000001",
  unmappedAudit: "a1b2c3d4-0000-4000-8000-000000000002",
  vendor: "4001",
} as const;

export const DRATA_FIXTURE_PERIOD = {
  periodFrom: "2026-07-01",
  periodUntil: "2026-10-01",
} as const;

export const DRATA_FIXTURE_FILE_NAME = "northwind-drata-v2-snapshot.tar.gz";
export const DRATA_JSON_FIXTURE_FILE_NAME = "northwind-drata-v2-snapshot.json";

const TAR_BLOCK_SIZE = 512;
const FIXED_MTIME = 1_786_752_000; // 2026-08-15T00:00:00Z

function sha256Hex(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function sha256Prefixed(bytes: Buffer): string {
  return `sha256:${sha256Hex(bytes)}`;
}

function writeOctal(buffer: Buffer, offset: number, length: number, value: number): void {
  const digits = value.toString(8).padStart(length - 1, "0");
  buffer.write(digits, offset, length - 1, "ascii");
  buffer[offset + length - 1] = 0;
}

function tarEntry(path: string, data: Buffer): Buffer {
  const pathBytes = Buffer.from(path, "utf8");
  if (pathBytes.length >= 100) {
    throw new Error(`ustar fixture path exceeds 99 bytes: ${path}`);
  }
  const header = Buffer.alloc(TAR_BLOCK_SIZE, 0);
  pathBytes.copy(header, 0);
  writeOctal(header, 100, 8, 0o644);
  writeOctal(header, 108, 8, 0);
  writeOctal(header, 116, 8, 0);
  writeOctal(header, 124, 12, data.length);
  writeOctal(header, 136, 12, FIXED_MTIME);
  header.fill(0x20, 148, 156);
  header[156] = 0x30;
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");

  let checksum = 0;
  for (const byte of header) checksum += byte;
  header.write(checksum.toString(8).padStart(6, "0"), 148, 6, "ascii");
  header[154] = 0;
  header[155] = 0x20;

  const remainder = data.length % TAR_BLOCK_SIZE;
  const padding = remainder === 0 ? Buffer.alloc(0) : Buffer.alloc(TAR_BLOCK_SIZE - remainder, 0);
  return Buffer.concat([header, data, padding]);
}

function buildTarGz(entries: ReadonlyArray<{ path: string; data: Buffer }>): Buffer {
  const chunks = entries.map(({ path, data }) => tarEntry(path, data));
  chunks.push(Buffer.alloc(TAR_BLOCK_SIZE * 2, 0));
  const gz = gzipSync(Buffer.concat(chunks), { level: 9 });
  gz.writeUInt32LE(0, 4);
  gz[9] = 3;
  return gz;
}

export type SyntheticDrataArchive = {
  fileName: string;
  bytes: Buffer;
  archiveDigest: string;
  validEvidencePdfDigest: string;
};

/**
 * Builds a deterministic recorded Drata API v2 `.tar.gz` snapshot bundle covering:
 * - Preserved: controls (`DCF-1002` active, `DCF-1099` archived/excluded), valid `S3_FILE` PDF with
 *   backdated `filedAt`, `BUILDER` HTML policy converted to plain text, SOC 2 / ISO 27001 mappings.
 * - Missing links: unmapped framework (`HIPAA`), section requirement (`CC6`), unmapped code (`PI1.2`),
 *   missing bundled file, unresolved owner email.
 * - Unsupported: `URL` non-file artifact, disallowed `.xlsx` file, `UPLOADED` binary-only policy,
 *   unsupported control fields (`customFields`, `topics`), out-of-scope Drata entity (`vendor`).
 * - Outside observation period: evidence dated `2026-03-10` and `2026-10-01`.
 * - Provenance only (`no_inferred_pass`): `PASSED`/`FAILED` monitoring tests, `isReady` flags, audit status.
 */
export function buildSyntheticDrataArchive(): SyntheticDrataArchive {
  const ids = DRATA_FIXTURE_IDS;
  const validPdf = Buffer.from("%PDF-1.7\n% Northwind synthetic Drata Q3 2026 access review sign-off\n", "utf8");
  const q1Pdf = Buffer.from("%PDF-1.7\n% Northwind synthetic Drata Q1 2026 historical access review\n", "utf8");
  const q4Txt = Buffer.from("Northwind synthetic Q4 boundary evidence dated 2026-10-01\n", "utf8");
  const fakeXlsx = Buffer.from("PK\x03\x04synthetic-xlsx-not-allowed-in-evidence-store", "binary");

  const validPath = "files/evidence/701/8001_v1_q3-access-review.pdf";
  const q1Path = "files/evidence/702/8002_v1_q1-access-review.pdf";
  const q4Path = "files/evidence/703/8003_v1_q4-boundary.txt";
  const xlsxPath = "files/evidence/705/8005_v1_access-matrix.xlsx";
  const missingPath = "files/evidence/706/8006_v1_missing-signoff.pdf";

  const snapshot = {
    schemaVersion: 1,
    sourcePlatform: "drata",
    apiVersion: "v2",
    apiBaseUrl: "https://public-api.drata.com/public/v2",
    capturedAt: "2026-09-15T12:00:00Z",
    workspace: {
      id: ids.workspace,
      name: "Northwind Drata Program",
      primary: true,
    },
    users: [
      { id: 1, email: "priya@northwind.example", firstName: "Priya", lastName: "Shah" },
      { id: 2, email: "former-owner@northwind.example", firstName: "Alex", lastName: "Rivera" },
    ],
    frameworks: [
      {
        id: 10,
        tag: "SOC_2",
        slug: "soc-2",
        name: "SOC 2",
        isEnabled: true,
        isReady: true,
        requirements: [
          { id: 1001, code: "CC6.1", name: "Logical access controls", controlIds: [ids.controls.accessReview] },
          { id: 1002, code: "CC6", name: "Logical and physical access section", controlIds: [ids.controls.accessReview] },
          { id: 1003, code: "PI1.2", name: "Processing integrity inputs", controlIds: [ids.controls.accessReview] },
        ],
      },
      {
        id: 11,
        tag: "ISO270012022",
        slug: "iso-27001-2022",
        name: "ISO/IEC 27001:2022",
        isEnabled: true,
        isReady: false,
        requirements: [
          { id: 1101, code: "A.5.15", name: "Access control", controlIds: [ids.controls.accessReview] },
        ],
      },
      {
        id: 12,
        tag: "HIPAA",
        slug: "hipaa",
        name: "HIPAA",
        isEnabled: true,
        isReady: false,
        requirements: [
          { id: 1201, code: "164.312(a)(1)", name: "Access control", controlIds: [ids.controls.accessReview] },
        ],
      },
    ],
    controls: [
      {
        id: ids.controls.accessReview,
        code: "DCF-1002",
        slug: "quarterly-production-access-review",
        controlTemplateId: 1002,
        name: "Quarterly production access review",
        description: "Review privileged production accounts every quarter and remove stale access.",
        activity: "Production IAM and database access review",
        archivedAt: null,
        rationale: null,
        owners: {
          data: [
            { id: 1, email: "priya@northwind.example" },
            { id: 2, email: "former-owner@northwind.example" },
          ],
          totalCount: 2,
        },
        requirements: [
          { id: 1001, name: "CC6.1", frameworkId: 10 },
          { id: 1101, name: "A.5.15", frameworkId: 11 },
        ],
        evidenceIds: {
          validExternalEvidenceIds: [
            ids.evidence.validInPeriod,
            ids.evidence.outsideBeforePeriod,
            ids.evidence.outsideOnUntilBoundary,
            ids.evidence.externalUrlArtifact,
            ids.evidence.disallowedXlsx,
            ids.evidence.missingFile,
          ],
          invalidExternalEvidenceIds: [],
          validReportIds: [],
          invalidReportIds: [],
        },
        testIds: {
          passing: [ids.monitoringTests.passedMfa],
          failing: [ids.monitoringTests.failedDbEncryption],
          monitored: [ids.monitoringTests.passedMfa, ids.monitoringTests.failedDbEncryption],
        },
        flags: { hasEvidence: true, hasPolicy: true, isReady: true, isMonitored: true },
        frameworkTags: ["SOC_2", "ISO270012022"],
        topics: ["SECURITY"],
        customFields: [{ name: "tier", value: "tier-1" }],
      },
      {
        id: ids.controls.archivedVpn,
        code: "DCF-1099",
        slug: "legacy-vpn-token-rotation",
        controlTemplateId: null,
        name: "Legacy VPN token rotation",
        description: "Rotate hardware VPN tokens for legacy bastion hosts.",
        archivedAt: "2026-05-01T00:00:00Z",
        rationale: "Superseded by SSO zero-trust proxy.",
        owners: {
          data: [{ id: 2, email: "former-owner@northwind.example" }],
          totalCount: 1,
        },
        flags: { hasEvidence: false, hasPolicy: false, isReady: false },
      },
    ],
    evidence: [
      {
        id: ids.evidence.validInPeriod,
        name: "Q3 production access review sign-off",
        evidenceTemplateCode: "REQ-12",
        renewalDate: "2026-11-15",
        renewalScheduleType: "THREE_MONTHS",
        status: "READY",
        createdAt: "2026-08-20T09:00:00Z",
        owners: { data: [{ id: 1, email: "priya@northwind.example" }], totalCount: 1 },
        controls: { data: [{ id: ids.controls.accessReview, code: "DCF-1002" }], totalCount: 1 },
        artifacts: {
          data: [
            {
              id: ids.artifacts.validInPeriod,
              artifactVersion: 1,
              artifactType: "S3_FILE",
              artifactName: "q3-access-review",
              extension: "pdf",
              filedAt: "2026-08-15T14:30:00Z",
              createdAt: "2026-08-20T09:00:00Z",
              bundlePath: validPath,
              sha256: sha256Hex(validPdf),
              sizeBytes: validPdf.length,
            },
          ],
          totalCount: 1,
        },
      },
      {
        id: ids.evidence.outsideBeforePeriod,
        name: "Q1 historical access review",
        status: "EXPIRED",
        createdAt: "2026-03-10T10:00:00Z",
        controls: { data: [{ id: ids.controls.accessReview }], totalCount: 1 },
        artifacts: {
          data: [
            {
              id: ids.artifacts.outsideBeforePeriod,
              artifactVersion: 1,
              artifactType: "S3_FILE",
              artifactName: "q1-access-review",
              extension: "pdf",
              filedAt: "2026-03-10T10:00:00Z",
              createdAt: "2026-03-10T10:00:00Z",
              bundlePath: q1Path,
              sha256: sha256Hex(q1Pdf),
              sizeBytes: q1Pdf.length,
            },
          ],
          totalCount: 1,
        },
      },
      {
        id: ids.evidence.outsideOnUntilBoundary,
        name: "Q4 access review boundary check",
        status: "READY",
        createdAt: "2026-10-01T00:00:00Z",
        controls: { data: [{ id: ids.controls.accessReview }], totalCount: 1 },
        artifacts: {
          data: [
            {
              id: ids.artifacts.outsideOnUntilBoundary,
              artifactVersion: 1,
              artifactType: "S3_FILE",
              artifactName: "q4-boundary",
              extension: "txt",
              filedAt: "2026-10-01T00:00:00Z",
              createdAt: "2026-10-01T00:00:00Z",
              bundlePath: q4Path,
              sha256: sha256Hex(q4Txt),
              sizeBytes: q4Txt.length,
            },
          ],
          totalCount: 1,
        },
      },
      {
        id: ids.evidence.externalUrlArtifact,
        name: "External ticket link evidence",
        status: "READY",
        createdAt: "2026-08-18T12:00:00Z",
        controls: { data: [{ id: ids.controls.accessReview }], totalCount: 1 },
        artifacts: {
          data: [
            {
              id: ids.artifacts.externalUrlArtifact,
              artifactVersion: 1,
              artifactType: "URL",
              artifactName: "jira-access-ticket",
              filedAt: "2026-08-18T12:00:00Z",
              createdAt: "2026-08-18T12:00:00Z",
            },
          ],
          totalCount: 1,
        },
      },
      {
        id: ids.evidence.disallowedXlsx,
        name: "Spreadsheet access matrix",
        status: "READY",
        createdAt: "2026-08-19T12:00:00Z",
        controls: { data: [{ id: ids.controls.accessReview }], totalCount: 1 },
        artifacts: {
          data: [
            {
              id: ids.artifacts.disallowedXlsx,
              artifactVersion: 1,
              artifactType: "S3_FILE",
              artifactName: "access-matrix",
              extension: "xlsx",
              filedAt: "2026-08-19T12:00:00Z",
              createdAt: "2026-08-19T12:00:00Z",
              bundlePath: xlsxPath,
              sha256: sha256Hex(fakeXlsx),
              sizeBytes: fakeXlsx.length,
            },
          ],
          totalCount: 1,
        },
      },
      {
        id: ids.evidence.missingFile,
        name: "Missing bundle artifact",
        status: "READY",
        createdAt: "2026-08-21T12:00:00Z",
        controls: { data: [{ id: ids.controls.accessReview }], totalCount: 1 },
        artifacts: {
          data: [
            {
              id: ids.artifacts.missingFile,
              artifactVersion: 1,
              artifactType: "S3_FILE",
              artifactName: "missing-signoff",
              extension: "pdf",
              filedAt: "2026-08-21T12:00:00Z",
              createdAt: "2026-08-21T12:00:00Z",
              bundlePath: missingPath,
            },
          ],
          totalCount: 1,
        },
      },
    ],
    policies: [
      {
        id: ids.policies.builderPolicy,
        name: "Access Control Policy",
        status: "ACTIVE",
        currentVersionId: ids.policies.builderVersion,
        owner: { id: 1, email: "priya@northwind.example" },
        controls: [{ id: ids.controls.accessReview, code: "DCF-1002" }],
        controlsExpanded: true,
        versions: [
          {
            id: ids.policies.builderVersion,
            version: 1,
            subVersion: 0,
            current: true,
            type: "BUILDER",
            policyVersionStatus: "PUBLISHED",
            approvedAt: "2026-08-01T11:00:00Z",
            publishedAt: "2026-08-01T12:00:00Z",
            htmlContent: "<h1>Access Control Policy</h1><p>Production systems require least-privilege access and quarterly review.</p>",
          },
        ],
      },
      {
        id: ids.policies.uploadedPolicy,
        name: "Uploaded Security Handbook",
        status: "ACTIVE",
        currentVersionId: ids.policies.uploadedVersion,
        owner: { id: 1, email: "priya@northwind.example" },
        controls: [{ id: ids.controls.accessReview, code: "DCF-1002" }],
        controlsExpanded: true,
        versions: [
          {
            id: ids.policies.uploadedVersion,
            version: 1,
            subVersion: 0,
            current: true,
            type: "UPLOADED",
            policyVersionStatus: "PUBLISHED",
            publishedAt: "2026-08-02T12:00:00Z",
            originalFileName: "security-handbook.pdf",
          },
        ],
      },
    ],
    monitoringTests: [
      {
        testId: ids.monitoringTests.passedMfa,
        id: 99001,
        name: "MFA enabled on production IdP accounts",
        checkResultStatus: "PASSED",
        checkStatus: "ENABLED",
        testSource: "DRATA",
        draft: false,
        lastPassedAt: "2026-09-14T23:00:00Z",
        controls: [{ id: ids.controls.accessReview, code: "DCF-1002" }],
      },
      {
        testId: ids.monitoringTests.failedDbEncryption,
        id: 99002,
        name: "Production database encryption at rest",
        checkResultStatus: "FAILED",
        checkStatus: "ENABLED",
        testSource: "DRATA",
        draft: false,
        failedSince: "2026-09-10T04:00:00Z",
        controls: [{ id: ids.controls.accessReview, code: "DCF-1002" }],
      },
    ],
    audits: [
      {
        id: ids.audit,
        frameworkType: "SOC_2_TYPE_2",
        startDate: "2026-07-01",
        endDate: "2026-09-30",
        status: "ACTIVE",
      },
      {
        id: ids.unmappedAudit,
        frameworkType: "HIPAA",
        startDate: "2026-07-01",
        endDate: "2026-09-30",
        status: "ACTIVE",
      },
    ],
    unsupportedEntities: [
      {
        entityType: "vendor",
        id: ids.vendor,
        name: "Acme Cloud Infrastructure",
        detail: "Drata vendor register records are outside v1 migration scope.",
      },
    ],
  };

  const jsonBytes = Buffer.from(JSON.stringify(snapshot, null, 2), "utf8");
  const bytes = buildTarGz([
    { path: "drata-snapshot.json", data: jsonBytes },
    { path: validPath, data: validPdf },
    { path: q1Path, data: q1Pdf },
    { path: q4Path, data: q4Txt },
    { path: xlsxPath, data: fakeXlsx },
  ]);

  return {
    fileName: DRATA_FIXTURE_FILE_NAME,
    bytes,
    archiveDigest: sha256Prefixed(bytes),
    validEvidencePdfDigest: sha256Prefixed(validPdf),
  };
}

/** Builds a lightweight standalone Drata API v2 `.json` snapshot without binary evidence files. */
export function buildSyntheticDrataJson(): {
  fileName: string;
  bytes: Buffer;
  archiveDigest: string;
} {
  const ids = DRATA_FIXTURE_IDS;
  const snapshot = {
    schemaVersion: 1,
    sourcePlatform: "drata",
    apiVersion: "v2",
    apiBaseUrl: "https://public-api.drata.com/public/v2",
    capturedAt: "2026-09-15T12:00:00Z",
    workspace: { id: ids.workspace, name: "Northwind Drata Program", primary: true },
    users: [{ id: 1, email: "priya@northwind.example", firstName: "Priya", lastName: "Shah" }],
    frameworks: [
      {
        id: 10,
        tag: "SOC_2",
        slug: "soc-2",
        name: "SOC 2",
        isEnabled: true,
        isReady: true,
        requirements: [{ id: 1001, code: "CC6.1", name: "Logical access controls", controlIds: [ids.controls.accessReview] }],
      },
    ],
    controls: [
      {
        id: ids.controls.accessReview,
        code: "DCF-1002",
        name: "Quarterly production access review",
        description: "Review privileged production accounts every quarter.",
        owners: { data: [{ id: 1, email: "priya@northwind.example" }], totalCount: 1 },
        flags: { isReady: true },
      },
    ],
    policies: [
      {
        id: ids.policies.builderPolicy,
        name: "Access Control Policy",
        status: "ACTIVE",
        currentVersionId: ids.policies.builderVersion,
        owner: { id: 1, email: "priya@northwind.example" },
        controls: [{ id: ids.controls.accessReview, code: "DCF-1002" }],
        controlsExpanded: true,
        versions: [
          {
            id: ids.policies.builderVersion,
            version: 1,
            subVersion: 0,
            current: true,
            type: "BUILDER",
            policyVersionStatus: "PUBLISHED",
            publishedAt: "2026-08-01T12:00:00Z",
            htmlContent: "<h1>Access Control Policy</h1><p>Least-privilege production access.</p>",
          },
        ],
      },
    ],
    monitoringTests: [
      {
        testId: ids.monitoringTests.passedMfa,
        name: "MFA enabled on production IdP accounts",
        checkResultStatus: "PASSED",
        checkStatus: "ENABLED",
        testSource: "DRATA",
        draft: false,
        controls: [{ id: ids.controls.accessReview }],
      },
    ],
  };

  const bytes = Buffer.from(JSON.stringify(snapshot, null, 2), "utf8");
  return {
    fileName: DRATA_JSON_FIXTURE_FILE_NAME,
    bytes,
    archiveDigest: sha256Prefixed(bytes),
  };
}
