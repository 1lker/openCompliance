import { expect, test } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import {
  PROWLER_MAX_REPORT_BYTES,
  PROWLER_SCANNER_VERSION_RANGE,
  PROWLER_VERIFICATION_FORMAT_V1,
  attachProwlerEvidence,
  coverageToCollectionComplete,
  createProwlerRequestId,
  decodeControlProwlerFindings,
  decodeFindingVerificationReceipt,
  decodeProwlerEvidence,
  decodeProwlerEvidencePage,
  decodeProwlerFinding,
  decodeProwlerFindingsPage,
  decodeProwlerReportBytes,
  decodeProwlerScanImportPage,
  decodeProwlerScanSummary,
  decodeProwlerScopeAssessment,
  listControlProwlerFindings,
  listProwlerEvidence,
  listProwlerScanFindings,
  listProwlerScanImports,
  mapProwlerAttachError,
  mergeProwlerEvidence,
  mergeProwlerFindings,
  parsePinnedProwlerCheck,
  prowlerRetryKey,
  readProwlerFindingVerification,
  readProwlerReportFile,
  type FindingVerificationReceipt,
  type ProwlerEvidence,
  type ProwlerFindingView,
  type ProwlerScanImportSummary,
  type ProwlerScopeAssessmentView,
} from "../src/controls/prowlerEvidenceTransport";
import { ControlApiError, ControlScopeError } from "../src/controls/transport";
import { formatProwlerExportCommand } from "../src/prowler-scans/prowlerShared";

const operator: WorkspaceAccess = {
  workspaceId: "aws-ops-fixture",
  memberId: "operator-1",
  role: "operator",
};

const validRecord: ProwlerEvidence = {
  id: "42",
  controlRevision: 2,
  scannerVersion: "5.53.0",
  accountId: "111122223333",
  checkId: "s3_account_level_public_access_blocks",
  resourceId: "arn:aws:s3:us-east-1:111122223333:account",
  observedAt: "2026-12-03T08:15:00Z",
  sourceDigest: `sha256:${"a".repeat(64)}`,
  reportedVerdict: "pass",
  reportedCoverage: "complete",
  freshnessAtImport: "recent",
  submittedByMemberId: operator.memberId,
  recordedAt: "2026-12-03T08:30:00Z",
};

const validFinding: ProwlerFindingView = {
  id: "901",
  scanId: "71",
  findingIndex: 0,
  findingUid: "prowler-aws-s3_account_level_public_access_blocks-111122223333-us-east-1-account",
  prowlerCheckId: "s3_account_level_public_access_blocks",
  catalogRuleId: "prowler.aws.s3_account_level_public_access_blocks",
  catalogRuleVersion: "1",
  region: "us-east-1",
  service: "s3",
  resourceId: "arn:aws:s3:us-east-1:111122223333:account",
  resourceType: "AwsS3AccountPublicAccessBlock",
  checkTitle: "S3 account-level public access block enabled",
  observedAt: "2026-12-03T08:15:00Z",
  rawStatusCode: "PASS",
  scannerSuppressed: false,
  suppressionNote: null,
  reportedVerdict: "pass",
  exceptionActive: false,
  effectiveVerdict: "passed",
  countsAsFailure: false,
  superseded: false,
  supersededByScanId: null,
  checkId: `prowler-${"a".repeat(64)}`,
};

const validScopeAssessed: ProwlerScopeAssessmentView = {
  itemKind: "check",
  itemKey: "s3_account_level_public_access_blocks",
  catalogRuleId: "prowler.aws.s3_account_level_public_access_blocks",
  assessmentState: "assessed",
  verdict: "passed",
  effectiveVerdict: "passed",
  findingCount: 1,
  passedCount: 1,
  failedCount: 0,
  mutedCount: 0,
  exceptedCount: 0,
  insufficientEvidenceCount: 0,
};

const validScopeNotAssessed: ProwlerScopeAssessmentView = {
  itemKind: "region",
  itemKey: "eu-west-1",
  catalogRuleId: null,
  assessmentState: "not_assessed",
  verdict: null,
  effectiveVerdict: null,
  findingCount: 0,
  passedCount: 0,
  failedCount: 0,
  mutedCount: 0,
  exceptedCount: 0,
  insufficientEvidenceCount: 0,
};

const validScanSummary: ProwlerScanImportSummary = {
  id: "71",
  sourceDigest: `sha256:${"c".repeat(64)}`,
  sourceSizeBytes: 8192,
  fileName: "prowler-prod.ocsf.json",
  scannerVersion: "5.53.0",
  ocsfSchemaVersion: "1.5.0",
  accountId: "111122223333",
  accountSource: "aws_connector",
  observedFrom: "2026-12-03T08:10:00Z",
  observedAt: "2026-12-03T08:15:00Z",
  findingCount: 12,
  passedCount: 10,
  failedCount: 1,
  mutedCount: 1,
  insufficientEvidenceCount: 0,
  expectedChecks: ["s3_account_level_public_access_blocks"],
  expectedRegions: ["us-east-1", "eu-west-1"],
  expectedServices: ["s3"],
  importedByMemberId: operator.memberId,
  importedAt: "2026-12-03T08:30:00Z",
  isLatestByObservationTime: true,
  supersededByScanId: null,
};

const validReceipt: FindingVerificationReceipt = {
  format: PROWLER_VERIFICATION_FORMAT_V1,
  finding: {
    sourceDigest: validScanSummary.sourceDigest,
    findingIndex: 0,
    findingUid: validFinding.findingUid,
    scannerVersion: "5.53.0",
    ocsfSchemaVersion: "1.5.0",
    accountId: "111122223333",
    prowlerCheckId: validFinding.prowlerCheckId,
    region: "us-east-1",
    service: "s3",
    resourceId: validFinding.resourceId,
    observedAt: validFinding.observedAt,
    rawStatusCode: "PASS",
    scannerSuppressed: false,
    reportedVerdict: "pass",
    checkId: validFinding.checkId,
  },
};

test.describe("prowlerEvidenceTransport unit tests", () => {
  test("preserves exact UTF-8 bytes including whitespace, CRLF, multi-byte UTF-8, and leading BOM", async () => {
    const bom = new Uint8Array([0xef, 0xbb, 0xbf]);
    const body = new TextEncoder().encode('  [{"note":"café — 日本語"}]\r\n\n');
    const exactBytes = new Uint8Array(bom.length + body.length);
    exactBytes.set(bom, 0);
    exactBytes.set(body, bom.length);

    const decoded = decodeProwlerReportBytes(exactBytes);
    expect(decoded.ok).toBe(true);
    if (!decoded.ok) return;
    expect(decoded.byteLength).toBe(exactBytes.byteLength);
    expect(Buffer.from(new TextEncoder().encode(decoded.report)).equals(Buffer.from(exactBytes))).toBe(true);

    const file = new File([exactBytes], "report.ocsf.json", { type: "application/json" });
    const prepared = await readProwlerReportFile(file);
    expect(prepared.ok).toBe(true);
    if (!prepared.ok) return;
    expect(prepared.fileName).toBe("report.ocsf.json");
    expect(prepared.byteLength).toBe(exactBytes.byteLength);
    expect(Buffer.from(new TextEncoder().encode(prepared.report)).equals(Buffer.from(exactBytes))).toBe(true);
  });

  test("enforces empty file, exact 256 KiB boundary, and strict UTF-8 rejection", async () => {
    const empty = decodeProwlerReportBytes(new Uint8Array(0));
    expect(empty.ok).toBe(false);
    if (!empty.ok) expect(empty.reason).toBe("empty");

    const exactLimit = new Uint8Array(PROWLER_MAX_REPORT_BYTES);
    exactLimit.fill(0x20); // ASCII spaces
    const atLimit = decodeProwlerReportBytes(exactLimit);
    expect(atLimit.ok).toBe(true);
    if (atLimit.ok) {
      expect(atLimit.byteLength).toBe(262_144);
      expect(atLimit.report.length).toBe(262_144);
    }

    const overLimit = new Uint8Array(PROWLER_MAX_REPORT_BYTES + 1);
    overLimit.fill(0x20);
    const tooLarge = decodeProwlerReportBytes(overLimit);
    expect(tooLarge.ok).toBe(false);
    if (!tooLarge.ok) expect(tooLarge.reason).toBe("too_large");

    const invalidSequences = [
      new Uint8Array([0x80]), // lone continuation byte
      new Uint8Array([0xff, 0xfe]), // invalid UTF-8 bytes
      new Uint8Array([0xe2, 0x82]), // truncated 3-byte sequence
      new Uint8Array([0xc0, 0xaf]), // overlong encoding
      new Uint8Array([0xed, 0xa0, 0x80]), // UTF-16 surrogate
    ];
    for (const seq of invalidSequences) {
      const result = decodeProwlerReportBytes(seq);
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.reason).toBe("invalid_utf8");
        expect(result.message).toContain("UTF-8");
      }
    }

    const overLimitFile = new File([overLimit], "too-large.json", { type: "application/json" });
    const fileTooLarge = await readProwlerReportFile(overLimitFile);
    expect(fileTooLarge.ok).toBe(false);
    if (!fileTooLarge.ok) expect(fileTooLarge.reason).toBe("too_large");
  });

  test("builds stable retry keys, valid request IDs, and coverage flags", () => {
    const id1 = createProwlerRequestId();
    const id2 = createProwlerRequestId();
    expect(id1).toMatch(/^[a-f0-9]{32}$/);
    expect(id2).toMatch(/^[a-f0-9]{32}$/);
    expect(id1).not.toBe(id2);

    const k1 = prowlerRetryKey("12", 2, "unknown", '[{"a":1}]\n');
    const k2 = prowlerRetryKey("12", 2, "unknown", '[{"a":1}]\n');
    const kTrimmed = prowlerRetryKey("12", 2, "unknown", '[{"a":1}]');
    const kCoverage = prowlerRetryKey("12", 2, "partial", '[{"a":1}]\n');
    const kRevision = prowlerRetryKey("12", 3, "unknown", '[{"a":1}]\n');
    const kControl = prowlerRetryKey("13", 2, "unknown", '[{"a":1}]\n');
    expect(k1).toBe(k2);
    expect(k1).not.toBe(kTrimmed);
    expect(k1).not.toBe(kCoverage);
    expect(k1).not.toBe(kRevision);
    expect(k1).not.toBe(kControl);

    expect(coverageToCollectionComplete("complete")).toBe(true);
    expect(coverageToCollectionComplete("partial")).toBe(false);
    expect(coverageToCollectionComplete("unknown")).toBeUndefined();
  });

  test("strictly decodes records, strips untrusted extra fields, and rejects invalid pages", () => {
    const untrusted = {
      ...validRecord,
      rawReport: '[{"secret":"synthetic-secret-marker"}]',
      message: "Synthetic raw message must be stripped",
      unmapped: { token: "synthetic-token" },
    };
    const decoded = decodeProwlerEvidence(untrusted);
    expect(decoded).toEqual(validRecord);
    expect(JSON.stringify(decoded)).not.toContain("synthetic-secret-marker");
    expect(JSON.stringify(decoded)).not.toContain("Synthetic raw message");

    for (const version of ["5.51.0", "5.52.0", "5.53.0", "5.54.0"]) {
      expect(decodeProwlerEvidence({ ...validRecord, scannerVersion: version }).scannerVersion).toBe(version);
    }

    const invalidCases: unknown[] = [
      null,
      [],
      { ...validRecord, id: "0" },
      { ...validRecord, controlRevision: 0 },
      { ...validRecord, accountId: "12345" },
      { ...validRecord, sourceDigest: "sha256:NOTHEX" },
      { ...validRecord, reportedVerdict: "compliant" },
      { ...validRecord, reportedCoverage: "full" },
      { ...validRecord, freshnessAtImport: "expired" },
      { ...validRecord, observedAt: "not-a-date" },
      { ...validRecord, resourceId: "bad\u0000arn" },
    ];
    for (const bad of invalidCases) {
      expect(() => decodeProwlerEvidence(bad)).toThrow(ControlScopeError);
    }

    const page = decodeProwlerEvidencePage(
      {
        configuredAccountId: "111122223333",
        evidence: [validRecord, { ...validRecord, id: "37", controlRevision: 1 }],
        nextBefore: "37",
      },
      operator,
      null,
    );
    expect(page.evidence).toHaveLength(2);
    expect(page.nextBefore).toBe("37");

    // Ascending IDs or wrong nextBefore must throw
    expect(() =>
      decodeProwlerEvidencePage(
        {
          configuredAccountId: "111122223333",
          evidence: [{ ...validRecord, id: "37" }, validRecord],
          nextBefore: null,
        },
        operator,
        null,
      ),
    ).toThrow(ControlScopeError);
    expect(() =>
      decodeProwlerEvidencePage(
        {
          configuredAccountId: "bad-account",
          evidence: [],
          nextBefore: null,
        },
        operator,
        null,
      ),
    ).toThrow(ControlScopeError);

    const merged = mergeProwlerEvidence(
      [{ ...validRecord, id: "30" }],
      [validRecord, { ...validRecord, id: "30" }, { ...validRecord, id: "100" }],
    );
    expect(merged.map((item) => item.id)).toEqual(["100", "42", "30"]);
  });

  test("strictly decodes PR #330 full-scan findings, scope assessments, scan pages, and verification receipts", () => {
    expect(decodeProwlerScopeAssessment({ ...validScopeAssessed, rawSecret: "drop-me" })).toEqual(validScopeAssessed);
    expect(decodeProwlerScopeAssessment(validScopeNotAssessed)).toEqual(validScopeNotAssessed);
    // not_assessed must never carry a non-null verdict or effectiveVerdict
    expect(() =>
      decodeProwlerScopeAssessment({ ...validScopeNotAssessed, verdict: "passed" }),
    ).toThrow(ControlScopeError);
    expect(() =>
      decodeProwlerScopeAssessment({ ...validScopeNotAssessed, effectiveVerdict: "passed" }),
    ).toThrow(ControlScopeError);
    expect(() =>
      decodeProwlerScopeAssessment({ ...validScopeAssessed, itemKind: "account" }),
    ).toThrow(ControlScopeError);

    const decodedFinding = decodeProwlerFinding({
      ...validFinding,
      rawReport: "must-strip-secret",
      credentials: "must-strip-creds",
    });
    expect(decodedFinding).toEqual(validFinding);
    expect(JSON.stringify(decodedFinding)).not.toContain("must-strip");

    // Unmapped Prowler checks and muted PASS / muted MANUAL findings decode with exact verdicts
    const unmappedMutedPass = decodeProwlerFinding({
      ...validFinding,
      id: "904",
      catalogRuleId: null,
      catalogRuleVersion: null,
      rawStatusCode: "PASS",
      scannerSuppressed: true,
      suppressionNote: "Muted in Prowler allowlist; underlying check passed.",
      reportedVerdict: "pass",
      effectiveVerdict: "passed",
      countsAsFailure: false,
    });
    expect(unmappedMutedPass.catalogRuleId).toBeNull();
    expect(unmappedMutedPass.catalogRuleVersion).toBeNull();
    expect(unmappedMutedPass.scannerSuppressed).toBe(true);
    expect(unmappedMutedPass.reportedVerdict).toBe("pass");

    const mutedManual = decodeProwlerFinding({
      ...validFinding,
      id: "905",
      catalogRuleId: null,
      catalogRuleVersion: null,
      rawStatusCode: "MANUAL",
      scannerSuppressed: true,
      suppressionNote: "Muted in Prowler allowlist; Prowler requires manual verification.",
      reportedVerdict: "insufficient_evidence",
      effectiveVerdict: "insufficient_evidence",
      countsAsFailure: false,
    });
    expect(mutedManual.scannerSuppressed).toBe(true);
    expect(mutedManual.reportedVerdict).toBe("insufficient_evidence");
    expect(mutedManual.countsAsFailure).toBe(false);

    expect(() => decodeProwlerFinding({ ...validFinding, id: "0" })).toThrow(ControlScopeError);
    expect(() => decodeProwlerFinding({ ...validFinding, effectiveVerdict: "compliant" })).toThrow(ControlScopeError);
    expect(() => decodeProwlerFinding({ ...validFinding, observedAt: "invalid" })).toThrow(ControlScopeError);

    const decodedControlFindings = decodeControlProwlerFindings(
      {
        controlId: "12",
        catalogRuleIds: ["prowler.aws.s3_account_level_public_access_blocks"],
        summary: {
          passingCount: 1,
          failingCount: 0,
          exceptedCount: 0,
          insufficientEvidenceCount: 0,
          notAssessedCount: 1,
          hasPassingEvidence: true,
        },
        scopeAssessments: [validScopeAssessed, validScopeNotAssessed],
        findings: [validFinding],
        nextAfter: "901",
        extraField: "drop-me",
      },
      operator,
      "12",
    );
    expect(decodedControlFindings.controlId).toBe("12");
    expect(decodedControlFindings.findings).toHaveLength(1);
    expect(decodedControlFindings.scopeAssessments).toHaveLength(2);
    expect(decodedControlFindings.nextAfter).toBe("901");
    expect("extraField" in decodedControlFindings).toBe(false);

    // Control ID mismatch or non-null nextAfter on empty findings must throw
    expect(() =>
      decodeControlProwlerFindings(
        {
          controlId: "99",
          catalogRuleIds: [],
          summary: {
            passingCount: 0,
            failingCount: 0,
            exceptedCount: 0,
            insufficientEvidenceCount: 0,
            notAssessedCount: 0,
            hasPassingEvidence: false,
          },
          scopeAssessments: [],
          findings: [],
          nextAfter: null,
        },
        operator,
        "12",
      ),
    ).toThrow(ControlScopeError);
    expect(() =>
      decodeControlProwlerFindings(
        {
          controlId: "12",
          catalogRuleIds: [],
          summary: {
            passingCount: 0,
            failingCount: 0,
            exceptedCount: 0,
            insufficientEvidenceCount: 0,
            notAssessedCount: 0,
            hasPassingEvidence: false,
          },
          scopeAssessments: [],
          findings: [],
          nextAfter: "901",
        },
        operator,
        "12",
      ),
    ).toThrow(ControlScopeError);

    expect(decodeProwlerScanSummary({ ...validScanSummary, rawPayload: "strip" })).toEqual(validScanSummary);
    expect(() => decodeProwlerScanSummary({ ...validScanSummary, accountId: "short" })).toThrow(ControlScopeError);
    expect(() => decodeProwlerScanSummary({ ...validScanSummary, sourceDigest: "md5:123" })).toThrow(ControlScopeError);

    const scanPage = decodeProwlerScanImportPage({ imports: [validScanSummary], nextAfter: "71" }, operator);
    expect(scanPage.imports).toHaveLength(1);
    expect(scanPage.nextAfter).toBe("71");
    expect(() => decodeProwlerScanImportPage({ imports: [], nextAfter: "71" }, operator)).toThrow(ControlScopeError);

    const findingsPage = decodeProwlerFindingsPage({ findings: [validFinding], nextAfter: null }, operator);
    expect(findingsPage.findings).toHaveLength(1);
    expect(() => decodeProwlerFindingsPage({ findings: [], nextAfter: "901" }, operator)).toThrow(ControlScopeError);

    const decodedReceipt = decodeFindingVerificationReceipt({
      ...validReceipt,
      finding: { ...validReceipt.finding, secretToken: "strip-me" },
    });
    expect(decodedReceipt).toEqual(validReceipt);
    expect(JSON.stringify(decodedReceipt)).not.toContain("strip-me");
    expect(
      decodeFindingVerificationReceipt({
        ...validReceipt,
        finding: {
          ...validReceipt.finding,
          scannerVersion: "5.54.0",
          rawStatusCode: "PASS",
          scannerSuppressed: true,
          reportedVerdict: "pass",
        },
      }).finding.reportedVerdict,
    ).toBe("pass");
    expect(
      decodeFindingVerificationReceipt({
        ...validReceipt,
        finding: {
          ...validReceipt.finding,
          scannerVersion: "5.54.0",
          rawStatusCode: "MANUAL",
          scannerSuppressed: true,
          reportedVerdict: "insufficient_evidence",
        },
      }).finding.reportedVerdict,
    ).toBe("insufficient_evidence");
    expect(() => decodeFindingVerificationReceipt({ ...validReceipt, format: "wrong.format" })).toThrow(ControlScopeError);

    const mergedFindings = mergeProwlerFindings(
      [validFinding, { ...validFinding, id: "902", region: "us-west-2" }],
      [{ ...validFinding, id: "902", region: "eu-west-1" }, { ...validFinding, id: "903" }],
    );
    expect(mergedFindings.map((item) => `${item.id}:${item.region}`)).toEqual([
      "901:us-east-1",
      "902:eu-west-1",
      "903:us-east-1",
    ]);
  });

  test("maps all backend attach error codes cleanly without echoing untrusted text", () => {
    expect(mapProwlerAttachError(new ControlApiError(409, "revision_changed"), "111122223333", 2))
      .toEqual({ kind: "revision_changed" });
    expect(mapProwlerAttachError(new ControlApiError(404, "not_found"), "111122223333", 2))
      .toEqual({ kind: "scope_disabled" });
    expect(mapProwlerAttachError(new ControlApiError(409, "request_id_reused"), "111122223333", 2).kind)
      .toBe("request_id_reused");
    const dup = mapProwlerAttachError(new ControlApiError(409, "prowler_report_already_attached"), "111122223333", 2);
    expect(dup.kind).toBe("already_attached");
    if (dup.kind === "already_attached") expect(dup.message).toContain("revision 2");

    for (const code of [
      "invalid_prowler_report",
      "unsupported_prowler_report",
      "prowler_finding_missing",
      "prowler_report_ambiguous",
      "prowler_scope_mismatch",
      "prowler_finding_suppressed",
      "prowler_observation_in_future",
    ]) {
      const mapped = mapProwlerAttachError(new ControlApiError(400, code), "111122223333", 2);
      expect(mapped.kind).toBe("rejected");
      if (mapped.kind === "rejected") expect(mapped.code).toBe(code);
    }

    expect(PROWLER_SCANNER_VERSION_RANGE).toContain("5.51.0");
    expect(PROWLER_SCANNER_VERSION_RANGE).toContain("5.54.0");
    const unsupported = mapProwlerAttachError(
      new ControlApiError(400, "unsupported_prowler_report"),
      "111122223333",
      2,
    );
    expect(unsupported.kind).toBe("rejected");
    if (unsupported.kind === "rejected") {
      expect(unsupported.message).toContain("5.51.0");
      expect(unsupported.message).toContain("5.54.0");
    }

    const tooBigPayload = mapProwlerAttachError(new ControlApiError(413), "111122223333", 2);
    expect(tooBigPayload.kind).toBe("rejected");
    if (tooBigPayload.kind === "rejected") {
      expect(tooBigPayload.code).toBe("payload_too_large");
      expect(tooBigPayload.message).toContain("payload size limit");
    }

    const transient = mapProwlerAttachError(new ControlApiError(503, "unavailable"), "111122223333", 2);
    expect(transient.kind).toBe("transient");
  });

  test("refuses demo/non-operator requests before fetch and verifies exact PR #330 endpoint URLs", async () => {
    const originalFetch = globalThis.fetch;
    let fetchCalls = 0;
    const requestedUrls: string[] = [];
    const controller = new AbortController();

    try {
      globalThis.fetch = (async () => {
        fetchCalls += 1;
        return new Response(JSON.stringify({ access: operator, configuredAccountId: null, evidence: [], nextBefore: null }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }) as typeof fetch;

      await expect(
        listProwlerEvidence({ ...operator, role: "reviewer" }, "12", null, controller.signal),
      ).rejects.toThrow(ControlScopeError);
      await expect(
        listProwlerEvidence({ ...operator, workspaceId: "demo" }, "12", null, controller.signal),
      ).rejects.toThrow(ControlScopeError);
      await expect(
        listControlProwlerFindings({ ...operator, role: "reviewer" }, "12", {}, controller.signal),
      ).rejects.toThrow(ControlScopeError);
      await expect(
        listControlProwlerFindings({ ...operator, workspaceId: "demo" }, "12", {}, controller.signal),
      ).rejects.toThrow(ControlScopeError);
      await expect(
        listProwlerScanImports({ ...operator, role: "tester" }, null, controller.signal),
      ).rejects.toThrow(ControlScopeError);
      await expect(
        listProwlerScanFindings({ ...operator, workspaceId: "demo" }, "71", {}, controller.signal),
      ).rejects.toThrow(ControlScopeError);
      await expect(
        readProwlerFindingVerification({ ...operator, role: "reviewer" }, "71", "901", controller.signal),
      ).rejects.toThrow(ControlScopeError);
      await expect(
        attachProwlerEvidence(
          { ...operator, role: "reviewer" },
          "12",
          2,
          { report: "[]", coverage: "unknown" },
          "abcdef0123456789abcdef0123456789",
          controller.signal,
          "111122223333",
        ),
      ).rejects.toThrow(ControlScopeError);
      expect(fetchCalls).toBe(0);

      // Verify exact query URLs on full-scan endpoints and access-free verification receipt decoding
      globalThis.fetch = (async (input: RequestInfo | URL) => {
        const url = String(input);
        requestedUrls.push(url);
        if (url.includes("/prowler-findings")) {
          return new Response(
            JSON.stringify({
              access: operator,
              controlId: "12",
              catalogRuleIds: ["prowler.aws.s3_account_level_public_access_blocks"],
              summary: {
                passingCount: 1,
                failingCount: 0,
                exceptedCount: 0,
                insufficientEvidenceCount: 0,
                notAssessedCount: 0,
                hasPassingEvidence: true,
              },
              scopeAssessments: [validScopeAssessed],
              findings: [validFinding],
              nextAfter: null,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (url.includes("/verification")) {
          return new Response(JSON.stringify(validReceipt), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        if (url.includes("/findings")) {
          return new Response(
            JSON.stringify({ access: operator, findings: [validFinding], nextAfter: null }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        return new Response(
          JSON.stringify({ access: operator, imports: [validScanSummary], nextAfter: null }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }) as typeof fetch;

      await listControlProwlerFindings(
        operator,
        "12",
        { includeSuperseded: true, after: "900" },
        controller.signal,
      );
      await listProwlerScanImports(operator, "70", controller.signal);
      await listProwlerScanFindings(operator, "71", { controlId: "12", after: "900" }, controller.signal);
      const receipt = await readProwlerFindingVerification(operator, "71", "901", controller.signal);
      expect(receipt).toEqual(validReceipt);
      expect(requestedUrls).toEqual([
        "/api/controls/12/prowler-findings?includeSuperseded=true&after=900",
        "/api/prowler-imports?after=70",
        "/api/prowler-imports/71/findings?controlId=12&after=900",
        "/api/prowler-imports/71/findings/901/verification",
      ]);

      // Verify verification receipt surfaces HTTP error status/code cleanly
      globalThis.fetch = (async () =>
        new Response(JSON.stringify({ error: "conflict" }), {
          status: 409,
          headers: { "Content-Type": "application/json" },
        })) as typeof fetch;
      await expect(
        readProwlerFindingVerification(operator, "71", "901", controller.signal),
      ).rejects.toMatchObject({ status: 409, code: "conflict" });

      // Verify exact legacy attach body sent and strict response binding
      let sentBody: Record<string, unknown> | undefined;
      globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
        fetchCalls += 1;
        sentBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return new Response(
          JSON.stringify({
            access: operator,
            evidence: { ...validRecord, reportedCoverage: "unknown" },
          }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }) as typeof fetch;

      const rawReport = '[{"synthetic":true}]  \n';
      const attached = await attachProwlerEvidence(
        operator,
        "12",
        2,
        { report: rawReport, coverage: "unknown" },
        "0123456789abcdef0123456789abcdef",
        controller.signal,
        "111122223333",
      );
      expect(attached.status).toBe(201);
      expect(sentBody).toEqual({
        workspaceId: operator.workspaceId,
        memberId: operator.memberId,
        requestId: "0123456789abcdef0123456789abcdef",
        expectedRevision: 2,
        report: rawReport,
      });
      expect("collectionComplete" in (sentBody ?? {})).toBe(false);

      // Mismatched revision on receipt must throw ControlScopeError
      globalThis.fetch = (async () =>
        new Response(
          JSON.stringify({
            access: operator,
            evidence: { ...validRecord, controlRevision: 3, reportedCoverage: "complete" },
          }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        )) as typeof fetch;

      await expect(
        attachProwlerEvidence(
          operator,
          "12",
          2,
          { report: rawReport, coverage: "complete" },
          "0123456789abcdef0123456789abcdef",
          controller.signal,
          "111122223333",
        ),
      ).rejects.toThrow(ControlScopeError);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  test("parses pinned Prowler check observations defensively including muted suppressions", () => {
    const pinnedCheck: Check = {
      id: validFinding.checkId,
      title: "Prowler: S3 account-level public access block enabled",
      description: "Imported Prowler AWS finding.",
      repository: "111122223333 · us-east-1 · s3 · arn:aws:s3:us-east-1:111122223333:account",
      checkedAt: "2026-12-03T08:15:00Z",
      status: "failed",
      rule: "prowler.aws.s3_account_level_public_access_blocks",
      bundleAvailable: null,
      observations: [
        {
          id: "obs-1",
          label: "Prowler finding",
          detail:
            "Finding #3 (uid-abc-123): check s3_account_level_public_access_blocks on arn:aws:s3:us-east-1:111122223333:account (us-east-1, s3) reported FAIL",
          recordedAt: "2026-12-03T08:15:00Z",
          source: `Prowler 5.53.0 JSON-OCSF (${validScanSummary.sourceDigest})`,
        },
        {
          id: "obs-2",
          label: "Scanner suppression (muted)",
          detail: "Muted in Prowler allowlist; still counts as a failure in openCompliance.",
          recordedAt: "2026-12-03T08:15:00Z",
          source: "Prowler 5.53.0",
        },
      ],
    };

    const parsed = parsePinnedProwlerCheck(pinnedCheck);
    expect(parsed).toEqual({
      title: pinnedCheck.title,
      status: "failed",
      checkedAt: "2026-12-03T08:15:00Z",
      scannerVersion: "5.53.0",
      sourceDigest: validScanSummary.sourceDigest,
      findingIndex: 3,
      findingUid: "uid-abc-123",
      prowlerCheckId: "s3_account_level_public_access_blocks",
      accountId: "111122223333",
      region: "us-east-1",
      service: "s3",
      resourceId: "arn:aws:s3:us-east-1:111122223333:account",
      rawStatusCode: "FAIL",
      scannerSuppressed: true,
      suppressionNote: "Muted in Prowler allowlist; still counts as a failure in openCompliance.",
    });

    // Minimal/unrecognized observation format still parses gracefully
    const minimalCheck: Check = {
      ...pinnedCheck,
      repository: "custom-resource",
      observations: [],
    };
    const minimalParsed = parsePinnedProwlerCheck(minimalCheck);
    expect(minimalParsed.resourceId).toBe("custom-resource");
    expect(minimalParsed.accountId).toBeUndefined();
    expect(minimalParsed.sourceDigest).toBeUndefined();
    expect(minimalParsed.scannerSuppressed).toBe(false);
  });

  test("formatProwlerExportCommand never combines mutually exclusive --checks and --services", () => {
    expect(formatProwlerExportCommand()).toBe("prowler aws -M json-ocsf");
    expect(formatProwlerExportCommand(null)).toBe("prowler aws -M json-ocsf");
    expect(formatProwlerExportCommand({})).toBe("prowler aws -M json-ocsf");

    const checksOnly = formatProwlerExportCommand({
      expectedChecks: ["s3_account_level_public_access_blocks", "iam_root_mfa_enabled"],
      expectedRegions: ["us-east-1"],
    });
    expect(checksOnly).toBe(
      "prowler aws -M json-ocsf --checks s3_account_level_public_access_blocks iam_root_mfa_enabled --region us-east-1",
    );

    const servicesOnly = formatProwlerExportCommand({
      expectedServices: ["s3", "ec2"],
      expectedRegions: ["us-east-1", "eu-west-1"],
    });
    expect(servicesOnly).toBe(
      "prowler aws -M json-ocsf --services s3 ec2 --region us-east-1 eu-west-1",
    );

    const regionsOnly = formatProwlerExportCommand({
      expectedRegions: ["us-east-1"],
    });
    expect(regionsOnly).toBe("prowler aws -M json-ocsf --region us-east-1");

    // Overlapping checks + services: deduplicates into --services without --checks.
    const overlapping = formatProwlerExportCommand({
      expectedChecks: ["s3_account_level_public_access_blocks"],
      expectedServices: ["s3"],
      expectedRegions: ["us-east-1"],
    });
    expect(overlapping).toBe("prowler aws -M json-ocsf --services s3 --region us-east-1");

    // Disjoint + overlapping checks and services: emits one --services superset covering
    // every expected service plus the service prefix of every expected check.
    const combined = formatProwlerExportCommand({
      expectedChecks: [
        "s3_account_level_public_access_blocks",
        "iam_root_mfa_enabled",
        "awslambda_function_url_public",
      ],
      expectedServices: ["ec2", "s3"],
      expectedRegions: ["us-east-1", "eu-west-1"],
    });
    expect(combined).toBe(
      "prowler aws -M json-ocsf --services ec2 s3 iam awslambda --region us-east-1 eu-west-1",
    );

    for (const command of [checksOnly, servicesOnly, regionsOnly, overlapping, combined]) {
      expect(command.includes("--checks") && command.includes("--services")).toBe(false);
    }
  });
});
