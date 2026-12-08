import { expect, test } from "@playwright/test";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import {
  API_LIMITS,
  BODY_LIMIT,
  BODY_LIMIT_1K,
  BODY_LIMIT_2K,
  BODY_LIMIT_8K,
  BODY_LIMIT_16K,
  BODY_LIMIT_64K,
  BODY_LIMIT_256K,
  BODY_LIMIT_3M,
  CONTROL_IMPORT_MAX_BYTES,
  CUSTOM_RULE_ID_MAX,
  DOMAIN_MAX,
  EMAIL_MAX,
  EVIDENCE_OBJECT_MAX_BYTES,
  EXTERNAL_CODE_MAX,
  FILE_NAME_MAX,
  FRAMEWORK_EDITION_MAX,
  GOOGLE_EXPORT_MAX_BYTES,
  ID_MAX,
  LINKED_ITEMS_MAX,
  LONG_CONTENT_MAX,
  OIDC_SUBJECT_MAX_BYTES,
  PROWLER_MAX_REPORT_BYTES,
  REGISTER_PAGE_SIZE,
  SCANNER_NAME_MAX,
  SCOPE_DESCRIPTION_MAX,
  SCOPE_NAME_MAX,
  SELECTION_LIST_MAX,
  SHORT_REASON_MAX,
  STATEMENT_ENTRIES_MAX,
  TEXT_MAX,
  TITLE_MAX,
} from "../src/shared/limits";

const webRoot = fileURLToPath(new URL("..", import.meta.url));
const repoRoot = join(webRoot, "..", "..");
const srcRoot = join(webRoot, "src");

type SourceFile = { rel: string; lines: string[] };

function collectSourceFiles(dir: string, out: SourceFile[] = []): SourceFile[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    const rel = relative(srcRoot, full).replaceAll("\\", "/");
    if (entry.isDirectory()) {
      if (rel === "generated" || rel.startsWith("generated/")) continue;
      collectSourceFiles(full, out);
    } else if (entry.isFile() && /\.(ts|tsx)$/.test(entry.name)) {
      out.push({ rel: `src/${rel}`, lines: readFileSync(full, "utf8").split("\n") });
    }
  }
  return out.sort((a, b) => a.rel.localeCompare(b.rel));
}

function isCommentLine(line: string): boolean {
  const trimmed = line.trim();
  return trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*");
}

function findCodeMatches(files: readonly SourceFile[], pattern: RegExp): string[] {
  const hits: string[] = [];
  for (const file of files) {
    for (let index = 0; index < file.lines.length; index += 1) {
      const line = file.lines[index] ?? "";
      if (isCommentLine(line)) continue;
      if (pattern.test(line)) {
        hits.push(`${file.rel}:${index + 1}: ${line.trim()}`);
      }
    }
  }
  return hits;
}

function matchedFiles(files: readonly SourceFile[], pattern: RegExp): string[] {
  const found = new Set<string>();
  for (const file of files) {
    for (const line of file.lines) {
      if (isCommentLine(line)) continue;
      if (pattern.test(line)) {
        found.add(file.rel);
        break;
      }
    }
  }
  return [...found].sort();
}

function parseRustUsizeConst(relativePath: string, constName: string): number {
  const source = readFileSync(join(repoRoot, relativePath), "utf8");
  const match = new RegExp(`const\\s+${constName}\\s*:\\s*usize\\s*=\\s*([^;]+);`).exec(source);
  if (!match?.[1]) {
    throw new Error(`Could not locate \`const ${constName}: usize\` in ${relativePath}`);
  }
  const factors = match[1].replaceAll("_", "").split("*").map((part) => {
    const parsed = Number.parseInt(part.trim(), 10);
    if (!Number.isSafeInteger(parsed)) {
      throw new Error(`Non-integer factor "${part}" for ${constName} in ${relativePath}`);
    }
    return parsed;
  });
  return factors.reduce((product, factor) => product * factor, 1);
}

type OpenApiProperty = {
  maxLength?: number;
  minLength?: number;
  maxItems?: number;
  minimum?: number;
  maximum?: number;
  default?: number;
};

type OpenApiDoc = {
  "x-api-limits": Record<string, number>;
  components: {
    schemas: Record<string, { properties?: Record<string, OpenApiProperty> }>;
  };
};

test.describe("shared web helpers structural and contract guards", () => {
  const sourceFiles = collectSourceFiles(srcRoot);

  test("each shared helper lives once in apps/web/src/shared/*", () => {
    expect(
      matchedFiles(sourceFiles, /\b(?:function\s+isRecord|const\s+isRecord\s*=\s*\(|function\s+isPlainRecord|function\s+isStateRecord)\b/),
    ).toEqual(["src/shared/decoders.ts"]);

    expect(
      matchedFiles(sourceFiles, /\bfunction\s+(?:isNonNegativeSafeInteger|isPositiveSafeInteger|isNonNegativeSafeInt|isNonNegativeInt)\b/),
    ).toEqual(["src/shared/decoders.ts"]);

    expect(
      matchedFiles(sourceFiles, /\bfunction\s+(?:isTimestamp|isIsoTimestamp|isNullableTimestamp|isTime|isValidTimestamp|isNullableTime|isOptionalTime|isOptionalTimestamp)\b/),
    ).toEqual(["src/shared/decoders.ts"]);

    expect(
      matchedFiles(sourceFiles, /\bfunction\s+(?:isBoundedText|isValidText|isTrimmedText|trimProgramText|codePointLength|isValidId|isValidMemberId)\b/),
    ).toEqual(["src/shared/decoders.ts"]);

    expect(
      matchedFiles(sourceFiles, /\b(?:function|const)\s+(?:sameAccess|sameMemberScope|sessionScopeKey)\b/),
    ).toEqual(["src/shared/access.ts"]);

    expect(
      matchedFiles(sourceFiles, /\b(?:function|const)\s+(?:createRequestId|newRequestId|newMigrationRequestId|dsrRequestId|newChangeRequestId|riskRequestId|vulnerabilityRequestId|newSuggestionRequestId|createProwlerRequestId|createReviewRequestId|createAssignmentRequestId)\b/),
    ).toEqual(["src/shared/requestId.ts"]);

    expect(
      matchedFiles(sourceFiles, /\bclass\s+ApiError\b/),
    ).toEqual(["src/shared/apiError.ts"]);

    expect(
      matchedFiles(sourceFiles, /\bfunction\s+(?:errorCodeFromPayload|readErrorPayload|readErrorCode|readApiError|readErrorReason|isAuthError|isNotFoundError|apiErrorCode)\b/),
    ).toEqual(["src/shared/apiError.ts"]);

    expect(
      matchedFiles(sourceFiles, /\bconst\s+(?:SESSION_TIMEOUT_MS|REMEDIATION_LOOKUP_TIMEOUT_MS|REQUEST_TIMEOUT_MS|EXTENDED_REQUEST_TIMEOUT_MS|EXPORT_TIMEOUT_MS|VERIFICATION_TIMEOUT_MS|CONTROL_REQUEST_TIMEOUT_MS|READ_TIMEOUT_MS|PACKAGE_DOWNLOAD_TIMEOUT_MS)\b/),
    ).toEqual(["src/shared/timeouts.ts"]);

    // Only domain ApiError subclasses carrying extra typed fields may subclass ApiError;
    // every pure (status, code/reason?, payload?) error uses ApiError directly.
    const apiErrorSubclasses = findCodeMatches(sourceFiles, /\bclass\s+\w+\s+extends\s+ApiError\b/)
      .map((hit) => hit.replace(/:\d+:.*$/, ""));
    expect(apiErrorSubclasses.sort()).toEqual([
      "src/audit-engagements/types.ts",
      "src/github-connection/verification.ts",
      "src/internal-audits/types.ts",
      "src/prowler-scans/prowlerRegisterTransport.ts",
      "src/vulnerabilities/transport.ts",
    ]);
  });

  test("zero AbortSignal.timeout(...) literals or inline request-ID generators remain outside shared helpers", () => {
    expect(matchedFiles(sourceFiles, /\bAbortSignal\.timeout\s*\(/)).toEqual([
      "src/shared/timeouts.ts",
    ]);

    expect(matchedFiles(sourceFiles, /\bcrypto\.getRandomValues\s*\(/)).toEqual([
      "src/shared/requestId.ts",
    ]);

    // Only the OAuth CSRF state nonce in GitHub App manifest creation uses crypto.randomUUID directly.
    expect(matchedFiles(sourceFiles, /\brandomUUID\s*\(/)).toEqual([
      "src/github-connection/appManifest.ts",
    ]);
  });

  test("zero literal text or upload size limits remain outside src/shared/limits.ts", () => {
    const outsideLimits = sourceFiles.filter((file) => file.rel !== "src/shared/limits.ts");

    expect(
      findCodeMatches(outsideLimits, /\bmaxLength\s*=\s*\{\s*\d[\d_]*\s*\}/),
    ).toEqual([]);

    expect(
      findCodeMatches(outsideLimits, /\b(?:isValidText|isTrimmedText|validText)\s*\([^)]*,\s*\d[\d_]*\s*\)/),
    ).toEqual([]);

    expect(
      findCodeMatches(
        outsideLimits,
        /(?:codePointLength\([^)]*\)|\[\.\.\.[^]]+\]\.length)\s*(?:<=|>=|<|>)\s*(?:32|64|120|128|160|253|254|255|1000|1_000|2000|2_000|16000|16_000)\b/,
      ),
    ).toEqual([]);

    expect(
      findCodeMatches(
        outsideLimits,
        /\bconst\s+[A-Z][A-Z0-9_]*(?:MAX|LIMIT|CHARS|BYTES)\w*\s*=\s*(?:160|2000|2_000|1000|1_000|254|255|253|120|128|16_000|16000|256\s*\*\s*1024|64\s*\*\s*1024|2\s*\*\s*1024\s*\*\s*1024|8\s*\*\s*1024\s*\*\s*1024)\b/,
      ),
    ).toEqual([]);
  });

  test("shared web limits match apps/web/openapi.json x-api-limits and schema constraints", () => {
    const openapi = JSON.parse(readFileSync(join(webRoot, "openapi.json"), "utf8")) as OpenApiDoc;
    const xApiLimits = openapi["x-api-limits"];
    const schemas = openapi.components.schemas;

    // 1. Top-level x-api-limits extension and ApiLimits schema properties.
    expect(API_LIMITS).toEqual(xApiLimits);
    const apiLimitsProps = schemas.ApiLimits?.properties ?? {};
    for (const [key, value] of Object.entries(API_LIMITS)) {
      const prop = apiLimitsProps[key];
      expect(prop?.minimum, `ApiLimits.${key}.minimum`).toBe(value);
      expect(prop?.maximum, `ApiLimits.${key}.maximum`).toBe(value);
      expect(prop?.default, `ApiLimits.${key}.default`).toBe(value);
    }

    expect(ID_MAX).toBe(xApiLimits.idMax);
    expect(TITLE_MAX).toBe(xApiLimits.titleMax);
    expect(TEXT_MAX).toBe(xApiLimits.textMax);
    expect(EXTERNAL_CODE_MAX).toBe(xApiLimits.externalCodeMax);
    expect(EMAIL_MAX).toBe(xApiLimits.emailMax);
    expect(BODY_LIMIT_1K).toBe(xApiLimits.bodyLimit1k);
    expect(BODY_LIMIT_2K).toBe(xApiLimits.bodyLimit2k);
    expect(BODY_LIMIT_8K).toBe(xApiLimits.bodyLimit8k);
    expect(BODY_LIMIT_16K).toBe(xApiLimits.bodyLimit16k);
    expect(BODY_LIMIT).toBe(xApiLimits.bodyLimit);
    expect(BODY_LIMIT_64K).toBe(xApiLimits.bodyLimit64k);
    expect(BODY_LIMIT_256K).toBe(xApiLimits.bodyLimit256k);
    expect(BODY_LIMIT_3M).toBe(xApiLimits.bodyLimit3m);

    // 2. OpenAPI schema property maxLength and maxItems constraints.
    expect(OIDC_SUBJECT_MAX_BYTES).toBe(schemas.AddMember?.properties?.oidcSubject?.maxLength);
    expect(EMAIL_MAX).toBe(schemas.AddMember?.properties?.contactEmail?.maxLength);
    expect(TITLE_MAX).toBe(schemas.AddMember?.properties?.displayName?.maxLength);
    expect(ID_MAX).toBe(schemas.AddMember?.properties?.newMemberId?.maxLength);

    expect(FRAMEWORK_EDITION_MAX).toBe(schemas.AttachFrameworkReference?.properties?.edition?.maxLength);
    expect(EXTERNAL_CODE_MAX).toBe(schemas.AttachFrameworkReference?.properties?.referenceCode?.maxLength);

    expect(SCOPE_NAME_MAX).toBe(schemas.CreateScopeEntry?.properties?.name?.maxLength);
    expect(SCOPE_NAME_MAX).toBe(schemas.ReviseScopeEntry?.properties?.name?.maxLength);
    expect(SCOPE_DESCRIPTION_MAX).toBe(schemas.CreateScopeEntry?.properties?.description?.maxLength);
    expect(SCOPE_DESCRIPTION_MAX).toBe(schemas.ReviseScopeEntry?.properties?.description?.maxLength);

    expect(TITLE_MAX).toBe(schemas.CreateProcessingActivity?.properties?.name?.maxLength);
    expect(TEXT_MAX).toBe(schemas.CreateProcessingActivity?.properties?.purpose?.maxLength);
    expect(LONG_CONTENT_MAX).toBe(schemas.RecordDpia?.properties?.description?.maxLength);
    expect(LONG_CONTENT_MAX).toBe(schemas.RecordDpia?.properties?.dpoAdvice?.maxLength);
    expect(LONG_CONTENT_MAX).toBe(schemas.RecordDpia?.properties?.measures?.maxLength);
    expect(LONG_CONTENT_MAX).toBe(schemas.RecordDpia?.properties?.necessityAndProportionality?.maxLength);

    expect(STATEMENT_ENTRIES_MAX).toBe(schemas.CreateApplicabilityStatement?.properties?.entries?.maxItems);
    expect(SELECTION_LIST_MAX).toBe(schemas.PeriodPreviewRequest?.properties?.records?.maxItems);
    expect(SELECTION_LIST_MAX).toBe(schemas.AttachGitHubWindowSample?.properties?.samples?.maxItems);
    expect(LINKED_ITEMS_MAX).toBe(schemas.CreateProgramRisk?.properties?.scopeEntryIds?.maxItems);
    expect(LINKED_ITEMS_MAX).toBe(schemas.StatementEntry?.properties?.frameworkCitations?.maxItems);
    expect(LINKED_ITEMS_MAX).toBe(schemas.CreateVulnerability?.properties?.references?.maxItems);
  });

  test("shared web limits not yet in openapi.json match their Rust API constants", () => {
    expect(PROWLER_MAX_REPORT_BYTES).toBe(
      parseRustUsizeConst("apps/api/crates/controls/src/control_register/prowler/report.rs", "MAX_REPORT_BYTES"),
    );
    expect(EVIDENCE_OBJECT_MAX_BYTES).toBe(
      parseRustUsizeConst("apps/api/crates/core/src/evidence_store.rs", "MAX_OBJECT_BYTES"),
    );
    expect(EVIDENCE_OBJECT_MAX_BYTES).toBe(
      parseRustUsizeConst("apps/api/crates/controls/src/control_register/applicability_statements/export.rs", "MAX_DOWNLOAD_BYTES"),
    );
    expect(CONTROL_IMPORT_MAX_BYTES).toBe(
      parseRustUsizeConst("apps/api/crates/controls/src/control_register/starter_controls/import.rs", "DEFAULT_BODY_LIMIT"),
    );
    expect(GOOGLE_EXPORT_MAX_BYTES).toBe(
      parseRustUsizeConst("apps/api/crates/google-workspace/src/google_workspace/portable.rs", "MAX_BYTES"),
    );
    expect(SHORT_REASON_MAX).toBe(
      parseRustUsizeConst("apps/api/crates/github/src/github_repositories.rs", "MAX_REASON_CHARS"),
    );
    expect(SHORT_REASON_MAX).toBe(
      parseRustUsizeConst("apps/api/crates/bitbucket/src/bitbucket/constants.rs", "MAX_REASON_CHARS"),
    );
    expect(LONG_CONTENT_MAX).toBe(
      parseRustUsizeConst("apps/api/crates/controls/src/control_register/policies.rs", "CONTENT_MAX"),
    );
    expect(CUSTOM_RULE_ID_MAX).toBe(
      parseRustUsizeConst("apps/api/crates/controls/src/custom_rules.rs", "RULE_ID_MAX"),
    );
    expect(DOMAIN_MAX).toBe(
      parseRustUsizeConst("apps/api/crates/email-domain/src/email_domain/records.rs", "DOMAIN_MAX"),
    );
    expect(FILE_NAME_MAX).toBe(
      parseRustUsizeConst("apps/api/crates/controls/src/evidence_documents.rs", "FILE_NAME_LIMIT"),
    );
    expect(REGISTER_PAGE_SIZE).toBe(
      parseRustUsizeConst("apps/api/crates/controls/src/evidence_documents.rs", "PAGE_SIZE"),
    );
    expect(SCANNER_NAME_MAX).toBe(
      parseRustUsizeConst("apps/api/crates/controls/src/control_register/program_scope.rs", "NAME_LIMIT"),
    );
  });
});
