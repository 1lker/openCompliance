import { expect, test } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import {
  PROWLER_MAX_REPORT_BYTES,
  attachProwlerEvidence,
  coverageToCollectionComplete,
  createProwlerRequestId,
  decodeProwlerEvidence,
  decodeProwlerEvidencePage,
  decodeProwlerReportBytes,
  listProwlerEvidence,
  mapProwlerAttachError,
  mergeProwlerEvidence,
  prowlerRetryKey,
  readProwlerReportFile,
  type ProwlerEvidence,
} from "../src/controls/prowlerEvidenceTransport";
import { ControlApiError, ControlScopeError } from "../src/controls/transport";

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
      rawReport: "[{\"secret\":\"synthetic-secret-marker\"}]",
      message: "Synthetic raw message must be stripped",
      unmapped: { token: "synthetic-token" },
    };
    const decoded = decodeProwlerEvidence(untrusted);
    expect(decoded).toEqual(validRecord);
    expect(JSON.stringify(decoded)).not.toContain("synthetic-secret-marker");
    expect(JSON.stringify(decoded)).not.toContain("Synthetic raw message");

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

    const tooBigPayload = mapProwlerAttachError(new ControlApiError(413), "111122223333", 2);
    expect(tooBigPayload.kind).toBe("rejected");
    if (tooBigPayload.kind === "rejected") {
      expect(tooBigPayload.code).toBe("payload_too_large");
      expect(tooBigPayload.message).toContain("payload size limit");
    }

    const transient = mapProwlerAttachError(new ControlApiError(503, "unavailable"), "111122223333", 2);
    expect(transient.kind).toBe("transient");
  });

  test("refuses demo/non-operator requests before fetch and enforces exact response binding", async () => {
    const originalFetch = globalThis.fetch;
    let fetchCalls = 0;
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

      // Verify exact body sent and strict response binding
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
});
