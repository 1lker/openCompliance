import { expect, test } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { sameAccess, sameMemberScope, sessionScopeKey } from "../src/shared/access";
import {
  ApiError,
  apiErrorCode,
  errorCodeFromPayload,
  isAuthError,
  isNotFoundError,
  readApiError,
  readErrorCode,
  readErrorPayload,
} from "../src/shared/apiError";
import {
  codePointLength,
  isBoundedText,
  isIsoTimestamp,
  isNonBlankString,
  isNonEmptyString,
  isNonNegativeSafeInteger,
  isNullableBoolean,
  isNullableString,
  isNullableTimestamp,
  isOneOf,
  isOptionalString,
  isPositiveSafeInteger,
  isRecord,
  isStringArray,
  isTimestamp,
  isTrimmedText,
  isValidId,
  isValidText,
  trimProgramText,
} from "../src/shared/decoders";
import { ID_MAX } from "../src/shared/limits";
import { createRequestId } from "../src/shared/requestId";
import {
  EXPORT_TIMEOUT_MS,
  EXTENDED_REQUEST_TIMEOUT_MS,
  REMEDIATION_LOOKUP_TIMEOUT_MS,
  REQUEST_TIMEOUT_MS,
  SESSION_TIMEOUT_MS,
  VERIFICATION_TIMEOUT_MS,
  withRequestTimeout,
} from "../src/shared/timeouts";

test.describe("shared decoders", () => {
  test("isRecord accepts plain objects and rejects null, arrays, and primitives", () => {
    expect(isRecord({})).toBe(true);
    expect(isRecord({ a: 1 })).toBe(true);
    expect(isRecord(null)).toBe(false);
    expect(isRecord(undefined)).toBe(false);
    expect(isRecord([])).toBe(false);
    expect(isRecord("text")).toBe(false);
    expect(isRecord(42)).toBe(false);
  });

  test("integer guards distinguish non-negative and strictly positive safe integers", () => {
    expect(isNonNegativeSafeInteger(0)).toBe(true);
    expect(isPositiveSafeInteger(0)).toBe(false);
    expect(isNonNegativeSafeInteger(1)).toBe(true);
    expect(isPositiveSafeInteger(1)).toBe(true);
    expect(isNonNegativeSafeInteger(Number.MAX_SAFE_INTEGER)).toBe(true);
    expect(isPositiveSafeInteger(Number.MAX_SAFE_INTEGER)).toBe(true);

    for (const invalid of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1, "1", null]) {
      expect(isNonNegativeSafeInteger(invalid)).toBe(false);
      expect(isPositiveSafeInteger(invalid)).toBe(false);
    }
  });

  test("timestamp guards distinguish parseable timestamps, strict RFC 3339 timestamps, and nullable values", () => {
    expect(isTimestamp("2026-12-08T10:15:30Z")).toBe(true);
    expect(isIsoTimestamp("2026-12-08T10:15:30Z")).toBe(true);
    expect(isIsoTimestamp("2026-12-08T10:15:30.123456+02:00")).toBe(true);

    // Non-RFC-3339 date strings parse via Date.parse but are rejected by strict isIsoTimestamp.
    expect(isTimestamp("2026-12-08")).toBe(true);
    expect(isIsoTimestamp("2026-12-08")).toBe(false);

    // Strings matching the RFC 3339 pattern that are not real calendar instants fail Date.parse.
    expect(isIsoTimestamp("2026-13-99T99:99:99Z")).toBe(false);
    expect(isIsoTimestamp("2026-02-32T10:15:30Z")).toBe(false);
    expect(isTimestamp("2026-13-99T99:99:99Z")).toBe(false);

    expect(isNullableTimestamp(null)).toBe(true);
    expect(isNullableTimestamp("2026-12-08T10:15:30Z")).toBe(true);
    expect(isNullableTimestamp("not-a-date")).toBe(false);
    expect(isTimestamp("not-a-date")).toBe(false);
    expect(isTimestamp(null)).toBe(false);
  });

  test("string, nullable, array, and literal-set guards narrow expected shapes", () => {
    expect(isNonEmptyString("a")).toBe(true);
    expect(isNonEmptyString("   ")).toBe(true);
    expect(isNonEmptyString("")).toBe(false);

    expect(isNonBlankString("a")).toBe(true);
    expect(isNonBlankString("   ")).toBe(false);
    expect(isNonBlankString("")).toBe(false);

    expect(isNullableString(null)).toBe(true);
    expect(isNullableString("ok")).toBe(true);
    expect(isNullableString(undefined)).toBe(false);

    expect(isOptionalString(undefined)).toBe(true);
    expect(isOptionalString(null)).toBe(true);
    expect(isOptionalString("ok")).toBe(true);
    expect(isOptionalString(123)).toBe(false);

    expect(isNullableBoolean(null)).toBe(true);
    expect(isNullableBoolean(false)).toBe(true);
    expect(isNullableBoolean("false")).toBe(false);

    expect(isStringArray(["a", "b"])).toBe(true);
    expect(isStringArray(["a", 1])).toBe(false);
    expect(isStringArray("a")).toBe(false);

    const allowedList = ["open", "closed"] as const;
    const allowedSet = new Set(allowedList);
    expect(isOneOf(allowedList, "open")).toBe(true);
    expect(isOneOf(allowedList, "other")).toBe(false);
    expect(isOneOf(allowedSet, "closed")).toBe(true);
    expect(isOneOf(allowedSet, 1)).toBe(false);
  });

  test("isBoundedText rejects control chars while isValidText and isTrimmedText allow multiline Unicode text", () => {
    expect(isBoundedText("s3-bucket-1", 64)).toBe(true);
    expect(isBoundedText("line 1\nline 2", 64)).toBe(false);
    expect(isBoundedText("tab\tvalue", 64)).toBe(false);
    expect(isBoundedText("", 64)).toBe(false);

    // Empty strings and non-strings are rejected by both isValidText and isTrimmedText.
    for (const invalid of ["", null, undefined, 42, {}]) {
      expect(isValidText(invalid, 64)).toBe(false);
      expect(isTrimmedText(invalid, 64)).toBe(false);
    }

    // Exact maxCodePoints boundary vs one code point over the limit (ASCII and surrogate-pair emoji).
    expect(isValidText("a".repeat(64), 64)).toBe(true);
    expect(isValidText("a".repeat(65), 64)).toBe(false);
    expect(isTrimmedText("a".repeat(64), 64)).toBe(true);
    expect(isTrimmedText("a".repeat(65), 64)).toBe(false);

    // Surrogate-pair emoji is 1 Unicode code point but 2 UTF-16 code units.
    expect(codePointLength("🎉")).toBe(1);
    expect(isBoundedText("🎉", 1)).toBe(false);
    expect(isBoundedText("🎉", 2)).toBe(true);
    expect(isValidText("🎉", 1)).toBe(true);
    expect(isValidText("🎉🎉", 1)).toBe(false);
    expect(isTrimmedText("🎉", 1)).toBe(true);
    expect(isTrimmedText("🎉🎉", 1)).toBe(false);

    // Multiline user text is accepted by isValidText/isTrimmedText and NUL bytes are rejected.
    expect(isValidText("line 1\nline 2", 64)).toBe(true);
    expect(isTrimmedText("line 1\nline 2", 64)).toBe(true);
    expect(isValidText("bad\0text", 64)).toBe(false);
    expect(isTrimmedText("bad\0text", 64)).toBe(false);

    // Unicode whitespace is tolerated by isValidText, stripped by trimProgramText, and rejected by isTrimmedText.
    const padded = "\u00a0hello\u2003";
    expect(trimProgramText(padded)).toBe("hello");
    expect(isValidText(padded, 64)).toBe(true);
    expect(isTrimmedText(padded, 64)).toBe(false);
    expect(isTrimmedText(trimProgramText(padded), 64)).toBe(true);
  });

  test("isValidId enforces backend valid_id grammar and ID_MAX bound", () => {
    expect(isValidId("member_1-abc")).toBe(true);
    expect(isValidId("a".repeat(ID_MAX))).toBe(true);
    expect(isValidId("a".repeat(ID_MAX + 1))).toBe(false);
    expect(isValidId("")).toBe(false);
    expect(isValidId("UpperCase")).toBe(false);
    expect(isValidId("has space")).toBe(false);
    expect(isValidId("bad/slash")).toBe(false);
  });
});

test.describe("shared access comparison", () => {
  const fullOperator: WorkspaceAccess = {
    workspaceId: "northwind",
    memberId: "priya-shah",
    role: "operator",
    presets: ["administrator"],
    capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
  };

  test("sameAccess compares full session scope including presets and capabilities", () => {
    expect(sessionScopeKey(fullOperator)).toEqual([
      "northwind",
      "priya-shah",
      "operator",
      "administrator",
      "workspace_administration:workspace",
    ]);
    expect(sameAccess(fullOperator, { ...fullOperator })).toBe(true);
    expect(sameAccess(fullOperator, { ...fullOperator, workspaceId: "other" })).toBe(false);
    expect(sameAccess(fullOperator, { ...fullOperator, memberId: "other" })).toBe(false);
    expect(sameAccess(fullOperator, { ...fullOperator, role: "reviewer" })).toBe(false);
    expect(sameAccess(fullOperator, { ...fullOperator, presets: ["control_owner"] })).toBe(false);
    expect(sameAccess(fullOperator, {
      ...fullOperator,
      capabilities: [{ capability: "contribution", reach: "own_controls" }],
    })).toBe(false);
  });

  test("sameMemberScope compares workspace, member, and role without requiring presets or capabilities", () => {
    const envelopeAccess: WorkspaceAccess = {
      workspaceId: "northwind",
      memberId: "priya-shah",
      role: "operator",
    };
    expect(sameAccess(fullOperator, envelopeAccess)).toBe(false);
    expect(sameMemberScope(fullOperator, envelopeAccess)).toBe(true);
    expect(sameMemberScope(fullOperator, { ...envelopeAccess, role: "reviewer" })).toBe(false);
    expect(sameMemberScope(fullOperator, { ...envelopeAccess, workspaceId: "other" })).toBe(false);
    expect(sameMemberScope(fullOperator, { ...envelopeAccess, memberId: "other" })).toBe(false);
  });
});

test.describe("shared request IDs", () => {
  test("createRequestId returns valid 32-hex unprefixed IDs and sanitized prefixed IDs within ID_MAX", () => {
    const bareA = createRequestId();
    const bareB = createRequestId();
    expect(bareA).toMatch(/^[a-f0-9]{32}$/);
    expect(bareB).toMatch(/^[a-f0-9]{32}$/);
    expect(bareA).not.toBe(bareB);
    expect(isValidId(bareA)).toBe(true);

    const prefixed = createRequestId("eng");
    expect(prefixed).toMatch(/^eng-[a-f0-9]{32}$/);
    expect(isValidId(prefixed)).toBe(true);

    // Prefix longer than 31 chars would exceed ID_MAX (64) once "-<32hex>" is appended unless truncated.
    const longPrefix = "Audit/Scope!VeryLongPrefixNameExceedingLimit";
    expect(longPrefix.length + 1 + 32).toBeGreaterThan(ID_MAX);
    const sanitized = createRequestId(longPrefix);
    expect(isValidId(sanitized)).toBe(true);
    expect(sanitized.length).toBeLessThanOrEqual(ID_MAX);
    expect(sanitized).toMatch(/^audit-scope-very-[a-f0-9]{32}$/);

    const emptyPrefix = createRequestId("");
    expect(emptyPrefix).toMatch(/^req-[a-f0-9]{32}$/);
    expect(isValidId(emptyPrefix)).toBe(true);
  });
});

test.describe("shared API errors", () => {
  test("ApiError preserves HTTP message, status, code/reason parity, and optional payload", () => {
    const err = new ApiError(409, "revision_changed", { expected: 2 });
    expect(err).toBeInstanceOf(Error);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.name).toBe("ApiError");
    expect(err.message).toBe("Evidence request failed (HTTP 409)");
    expect(err.status).toBe(409);
    expect(err.code).toBe("revision_changed");
    expect(err.reason).toBe("revision_changed");
    expect(err.payload).toEqual({ expected: 2 });
  });

  test("error-body readers and status predicates handle JSON, empty, and non-JSON responses", async () => {
    expect(errorCodeFromPayload({ error: "not_found" })).toBe("not_found");
    expect(errorCodeFromPayload({ error: "" })).toBeUndefined();
    expect(errorCodeFromPayload("not-an-object")).toBeUndefined();

    const jsonResponse = new Response(JSON.stringify({ error: "invalid_request", field: "title" }), {
      status: 400,
      headers: { "Content-Type": "application/json" },
    });
    expect(await readErrorPayload(jsonResponse.clone())).toEqual({ error: "invalid_request", field: "title" });
    expect(await readErrorCode(jsonResponse.clone())).toBe("invalid_request");

    const withoutPayload = await readApiError(jsonResponse.clone());
    expect(withoutPayload).toBeInstanceOf(ApiError);
    expect(withoutPayload.status).toBe(400);
    expect(withoutPayload.code).toBe("invalid_request");
    expect(withoutPayload.reason).toBe("invalid_request");
    expect(withoutPayload.payload).toBeUndefined();

    const withPayload = await readApiError(jsonResponse, { includePayload: true });
    expect(withPayload.payload).toEqual({ error: "invalid_request", field: "title" });

    const textResponse = new Response("Bad Gateway", { status: 502 });
    const gatewayError = await readApiError(textResponse);
    expect(gatewayError.status).toBe(502);
    expect(gatewayError.code).toBeUndefined();

    expect(isAuthError(new ApiError(401))).toBe(true);
    expect(isAuthError(new ApiError(403))).toBe(true);
    expect(isAuthError(new ApiError(404))).toBe(false);
    expect(isAuthError(new Error("401"))).toBe(false);

    expect(isNotFoundError(new ApiError(404))).toBe(true);
    expect(isNotFoundError(new ApiError(400))).toBe(false);
    expect(isNotFoundError(new Error("404"))).toBe(false);

    expect(apiErrorCode(new ApiError(409, "conflict"))).toBe("conflict");
    expect(apiErrorCode(new Error("conflict"))).toBeUndefined();
  });
});

test.describe("shared timeouts", () => {
  test("named timeout constants preserve the expected millisecond ordering", () => {
    expect(SESSION_TIMEOUT_MS).toBe(5_000);
    expect(REMEDIATION_LOOKUP_TIMEOUT_MS).toBe(8_000);
    expect(REQUEST_TIMEOUT_MS).toBe(10_000);
    expect(EXTENDED_REQUEST_TIMEOUT_MS).toBe(15_000);
    expect(EXPORT_TIMEOUT_MS).toBe(20_000);
    expect(VERIFICATION_TIMEOUT_MS).toBe(35_000);
  });

  test("withRequestTimeout aborts on caller abort and on timeout expiry", async () => {
    const controller = new AbortController();
    const callerBounded = withRequestTimeout(controller.signal, REQUEST_TIMEOUT_MS);
    expect(callerBounded.aborted).toBe(false);
    const callerReason = new Error("cancelled");
    controller.abort(callerReason);
    expect(callerBounded.aborted).toBe(true);
    expect(callerBounded.reason).toBe(callerReason);

    const standalone = withRequestTimeout(undefined, 25);
    await new Promise<void>((resolve) => {
      if (standalone.aborted) {
        resolve();
        return;
      }
      standalone.addEventListener("abort", () => resolve(), { once: true });
    });
    expect(standalone.aborted).toBe(true);
    expect(standalone.reason).toBeInstanceOf(DOMException);
    expect((standalone.reason as DOMException).name).toBe("TimeoutError");

    const callerOpen = new AbortController();
    const timeoutBounded = withRequestTimeout(callerOpen.signal, 25);
    await new Promise<void>((resolve) => {
      if (timeoutBounded.aborted) {
        resolve();
        return;
      }
      timeoutBounded.addEventListener("abort", () => resolve(), { once: true });
    });
    expect(timeoutBounded.aborted).toBe(true);
    expect((timeoutBounded.reason as DOMException).name).toBe("TimeoutError");
  });
});
