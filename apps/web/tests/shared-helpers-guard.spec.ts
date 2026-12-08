import { expect, test } from "@playwright/test";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import * as sharedDecoders from "../src/shared/decoders";
import * as sharedLimits from "../src/shared/limits";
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

type SourceFile = { rel: string; lines: string[]; ast: ts.SourceFile };

function collectSourceFiles(dir: string, out: SourceFile[] = []): SourceFile[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    const rel = relative(srcRoot, full).replaceAll("\\", "/");
    if (entry.isDirectory()) {
      if (rel === "generated" || rel.startsWith("generated/")) continue;
      collectSourceFiles(full, out);
    } else if (entry.isFile() && /\.(ts|tsx)$/.test(entry.name)) {
      const text = readFileSync(full, "utf8");
      const ast = ts.createSourceFile(
        `src/${rel}`,
        text,
        ts.ScriptTarget.Latest,
        true,
        entry.name.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
      );
      out.push({ rel: `src/${rel}`, lines: text.split("\n"), ast });
    }
  }
  return out.sort((a, b) => a.rel.localeCompare(b.rel));
}

function walkAst(node: ts.Node, visit: (node: ts.Node) => void): void {
  visit(node);
  ts.forEachChild(node, (child) => walkAst(child, visit));
}

function formatHit(file: SourceFile, node: ts.Node): string {
  const line = file.ast.getLineAndCharacterOfPosition(node.getStart(file.ast)).line + 1;
  return `${file.rel}:${line}: ${(file.lines[line - 1] ?? "").trim()}`;
}

function unwrapExpression(expr: ts.Expression): ts.Expression {
  let current = expr;
  while (
    ts.isParenthesizedExpression(current)
    || ts.isAsExpression(current)
    || ts.isTypeAssertionExpression(current)
    || ts.isSatisfiesExpression(current)
    || ts.isNonNullExpression(current)
  ) {
    current = current.expression;
  }
  return current;
}

function isFunctionLikeInitializer(expr: ts.Expression): boolean {
  const inner = unwrapExpression(expr);
  return ts.isArrowFunction(inner) || ts.isFunctionExpression(inner);
}

function filesDefiningFunction(files: readonly SourceFile[], names: ReadonlySet<string>): string[] {
  const found = new Set<string>();
  for (const file of files) {
    walkAst(file.ast, (node) => {
      if (ts.isFunctionDeclaration(node) && node.name && names.has(node.name.text)) {
        found.add(file.rel);
        return;
      }
      if (
        ts.isVariableDeclaration(node)
        && ts.isIdentifier(node.name)
        && names.has(node.name.text)
        && node.initializer !== undefined
        && isFunctionLikeInitializer(node.initializer)
      ) {
        found.add(file.rel);
      }
    });
  }
  return [...found].sort();
}

function filesDefiningVariable(files: readonly SourceFile[], names: ReadonlySet<string>): string[] {
  const found = new Set<string>();
  for (const file of files) {
    walkAst(file.ast, (node) => {
      if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && names.has(node.name.text)) {
        found.add(file.rel);
      }
    });
  }
  return [...found].sort();
}

function classNameOf(node: ts.ClassLikeDeclaration): string | undefined {
  if (node.name) return node.name.text;
  if (ts.isVariableDeclaration(node.parent) && ts.isIdentifier(node.parent.name)) {
    return node.parent.name.text;
  }
  return undefined;
}

function findClassesNamed(files: readonly SourceFile[], className: string): string[] {
  const found = new Set<string>();
  for (const file of files) {
    walkAst(file.ast, (node) => {
      if ((ts.isClassDeclaration(node) || ts.isClassExpression(node)) && classNameOf(node) === className) {
        found.add(file.rel);
      }
    });
  }
  return [...found].sort();
}

function findClassesExtending(
  files: readonly SourceFile[],
  baseName: string,
  classNamePattern?: RegExp,
): string[] {
  const found: string[] = [];
  for (const file of files) {
    walkAst(file.ast, (node) => {
      if (!ts.isClassDeclaration(node) && !ts.isClassExpression(node)) return;
      const extendsClause = node.heritageClauses?.find((clause) => clause.token === ts.SyntaxKind.ExtendsKeyword);
      if (!extendsClause) return;
      const extendsBase = extendsClause.types.some((typeNode) => {
        const expr = typeNode.expression;
        return ts.isIdentifier(expr) ? expr.text === baseName : expr.getText(file.ast) === baseName;
      });
      if (!extendsBase) return;
      const name = classNameOf(node);
      if (classNamePattern && (!name || !classNamePattern.test(name))) return;
      found.push(`${file.rel}:${name ?? "<anonymous>"}`);
    });
  }
  return found.sort();
}

function filesCalling(
  files: readonly SourceFile[],
  predicate: (callee: ts.LeftHandSideExpression) => boolean,
): string[] {
  const found = new Set<string>();
  for (const file of files) {
    walkAst(file.ast, (node) => {
      if (ts.isCallExpression(node) && predicate(node.expression)) {
        found.add(file.rel);
      }
    });
  }
  return [...found].sort();
}

function evaluateNumericLiteralExpr(expr: ts.Expression): number | null {
  const inner = unwrapExpression(expr);
  if (ts.isNumericLiteral(inner)) {
    const value = Number(inner.text);
    return Number.isSafeInteger(value) ? value : null;
  }
  if (
    ts.isBinaryExpression(inner)
    && (inner.operatorToken.kind === ts.SyntaxKind.AsteriskToken
      || inner.operatorToken.kind === ts.SyntaxKind.AsteriskAsteriskToken)
  ) {
    const left = evaluateNumericLiteralExpr(inner.left);
    const right = evaluateNumericLiteralExpr(inner.right);
    if (left === null || right === null) return null;
    const result = inner.operatorToken.kind === ts.SyntaxKind.AsteriskToken ? left * right : left ** right;
    return Number.isSafeInteger(result) ? result : null;
  }
  return null;
}

function isCodePointLengthExpr(expr: ts.Expression): boolean {
  const inner = unwrapExpression(expr);
  if (
    ts.isCallExpression(inner)
    && ts.isIdentifier(inner.expression)
    && inner.expression.text === "codePointLength"
  ) {
    return true;
  }
  if (ts.isPropertyAccessExpression(inner) && inner.name.text === "length") {
    const target = unwrapExpression(inner.expression);
    if (
      ts.isArrayLiteralExpression(target)
      && target.elements.length === 1
      && target.elements[0] !== undefined
      && ts.isSpreadElement(target.elements[0])
    ) {
      return true;
    }
  }
  return false;
}

const COMPARISON_OPERATORS = new Set<ts.SyntaxKind>([
  ts.SyntaxKind.LessThanToken,
  ts.SyntaxKind.LessThanEqualsToken,
  ts.SyntaxKind.GreaterThanToken,
  ts.SyntaxKind.GreaterThanEqualsToken,
]);

const TEXT_VALIDATOR_CALLEES = new Set(["isValidText", "isTrimmedText", "isBoundedText", "validText"]);

// Derive every numeric limit value directly from apps/web/src/shared/limits.ts.
const SHARED_LIMIT_VALUES = new Set<number>(
  Object.values(sharedLimits).flatMap((value): number[] => {
    if (typeof value === "number") return [value];
    if (typeof value === "object" && value !== null) {
      return Object.values(value).filter((nested: unknown): nested is number => typeof nested === "number");
    }
    return [];
  }),
);

// Non-API-limit constants whose numeric value happens to coincide with an entry in src/shared/limits.ts.
const ALLOWED_NON_LIMIT_NUMERIC_CONSTS = new Set([
  "src/controls/prowlerEvidenceTransport.ts:WIRE_NOTE_MAX", // 1024-char Prowler wire metadata note cap (not BODY_LIMIT_1K)
  "src/evidence-documents/transport.ts:KIB", // 1024-byte display unit divisor for formatBytes
  "src/google-workspace/transport.ts:MAX_ID_LENGTH", // 128-char Google Directory entity ID cap (not CUSTOM_RULE_ID_MAX)
  "src/scoped-control-evidence/navigationState.ts:maxRestoreDepth", // 50-entry client navigation restore depth (not SELECTION_LIST_MAX)
  "src/ui/breakpoints.ts:COMPACT_BREAKPOINT_PX", // 1024 px layout breakpoint (not BODY_LIMIT_1K)
]);

type RustConstAliasTarget = { relativePath: string; constName: string };

function evaluateRustUsizeExpr(rawExpr: string, context: string): number {
  const trimmed = rawExpr.trim();
  if (trimmed.length === 0) {
    throw new Error(`Empty usize expression for ${context}`);
  }
  let product = 1;
  for (const part of trimmed.split("*")) {
    const normalized = part.trim().replaceAll("_", "");
    if (!/^\d+$/.test(normalized)) {
      throw new Error(`Unsupported usize expression "${trimmed}" (factor "${part.trim()}") for ${context}`);
    }
    const factor = Number(normalized);
    if (!Number.isSafeInteger(factor) || !Number.isSafeInteger(product * factor)) {
      throw new Error(`Unsafe integer in usize expression "${trimmed}" for ${context}`);
    }
    product *= factor;
  }
  return product;
}

function parseRustUsizeConst(
  relativePath: string,
  constName: string,
  aliases?: Readonly<Record<string, RustConstAliasTarget>>,
): number {
  const source = readFileSync(join(repoRoot, relativePath), "utf8");
  const match = new RegExp(`\\bconst\\s+${constName}\\s*:\\s*usize\\s*=\\s*([^;]+);`).exec(source);
  if (!match?.[1]) {
    throw new Error(`Could not locate \`const ${constName}: usize\` in ${relativePath}`);
  }
  const rawExpr = match[1].trim();
  const aliasTarget = aliases?.[rawExpr];
  if (aliasTarget) {
    return parseRustUsizeConst(aliasTarget.relativePath, aliasTarget.constName);
  }
  return evaluateRustUsizeExpr(rawExpr, `${constName} in ${relativePath}`);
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
    const exportedDecoderNames = Object.keys(sharedDecoders).sort();
    expect(exportedDecoderNames).toEqual([
      "codePointLength",
      "isBoundedText",
      "isIsoTimestamp",
      "isNonBlankString",
      "isNonEmptyString",
      "isNonNegativeSafeInteger",
      "isNullableBoolean",
      "isNullableString",
      "isNullableTimestamp",
      "isOneOf",
      "isOptionalString",
      "isPositiveSafeInteger",
      "isRecord",
      "isStringArray",
      "isTimestamp",
      "isTrimmedText",
      "isValidId",
      "isValidText",
      "trimProgramText",
    ]);

    const decoderNamesAndAliases = new Set<string>([
      ...exportedDecoderNames,
      "isPlainRecord",
      "isStateRecord",
      "isNonNegativeSafeInt",
      "isNonNegativeInt",
      "isTime",
      "isValidTimestamp",
      "isNullableTime",
      "isOptionalTime",
      "isOptionalTimestamp",
      "isValidMemberId",
    ]);
    expect(filesDefiningFunction(sourceFiles, decoderNamesAndAliases)).toEqual(["src/shared/decoders.ts"]);

    expect(
      filesDefiningFunction(sourceFiles, new Set(["sameAccess", "sameMemberScope", "sessionScopeKey", "isOtherScope"])),
    ).toEqual(["src/shared/access.ts"]);

    expect(
      filesDefiningFunction(
        sourceFiles,
        new Set([
          "createRequestId",
          "newRequestId",
          "newMigrationRequestId",
          "dsrRequestId",
          "newChangeRequestId",
          "riskRequestId",
          "vulnerabilityRequestId",
          "newSuggestionRequestId",
          "createProwlerRequestId",
          "createReviewRequestId",
          "createAssignmentRequestId",
        ]),
      ),
    ).toEqual(["src/shared/requestId.ts"]);

    expect(findClassesNamed(sourceFiles, "ApiError")).toEqual(["src/shared/apiError.ts"]);

    expect(
      filesDefiningFunction(
        sourceFiles,
        new Set([
          "errorCodeFromPayload",
          "readErrorPayload",
          "readErrorCode",
          "readApiError",
          "readErrorReason",
          "isAuthError",
          "isAuthFailure",
          "isNotFoundError",
          "apiErrorCode",
        ]),
      ),
    ).toEqual(["src/shared/apiError.ts"]);

    // Only shared/timeouts.ts and remediation/transport.ts (RemediationTimeoutError wrapper) define withRequestTimeout.
    expect(
      filesDefiningFunction(sourceFiles, new Set(["withRequestTimeout"])),
    ).toEqual([
      "src/remediation/transport.ts",
      "src/shared/timeouts.ts",
    ]);

    expect(
      filesDefiningVariable(
        sourceFiles,
        new Set([
          "SESSION_TIMEOUT_MS",
          "REMEDIATION_LOOKUP_TIMEOUT_MS",
          "REQUEST_TIMEOUT_MS",
          "EXTENDED_REQUEST_TIMEOUT_MS",
          "EXPORT_TIMEOUT_MS",
          "VERIFICATION_TIMEOUT_MS",
          "CONTROL_REQUEST_TIMEOUT_MS",
          "READ_TIMEOUT_MS",
          "PACKAGE_DOWNLOAD_TIMEOUT_MS",
        ]),
      ),
    ).toEqual(["src/shared/timeouts.ts"]);

    // Only domain ApiError subclasses carrying extra typed fields may subclass ApiError;
    // every pure (status, code/reason?, payload?) error uses ApiError directly.
    expect(findClassesExtending(sourceFiles, "ApiError")).toEqual([
      "src/audit-engagements/types.ts:EngagementApiError",
      "src/github-connection/verification.ts:VerificationProviderError",
      "src/internal-audits/types.ts:GovernanceApiError",
      "src/prowler-scans/prowlerRegisterTransport.ts:ProwlerRegisterApiError",
      "src/vulnerabilities/transport.ts:VulnerabilityApiError",
    ]);

    // No local *ApiError class may extend Error directly outside shared/apiError.ts
    // (except ChangeApiError, which intentionally does not trigger session expiry on 401/403).
    expect(findClassesExtending(sourceFiles, "Error", /ApiError$/)).toEqual([
      "src/change-records/transport.ts:ChangeApiError",
      "src/shared/apiError.ts:ApiError",
    ]);
  });

  test("zero AbortSignal.timeout(...) literals or inline request-ID generators remain outside shared helpers", () => {
    expect(
      filesCalling(
        sourceFiles,
        (callee) =>
          ts.isPropertyAccessExpression(callee)
          && ts.isIdentifier(callee.expression)
          && callee.expression.text === "AbortSignal"
          && callee.name.text === "timeout",
      ),
    ).toEqual(["src/shared/timeouts.ts"]);

    expect(
      filesCalling(
        sourceFiles,
        (callee) =>
          ts.isPropertyAccessExpression(callee)
          && ts.isIdentifier(callee.expression)
          && callee.expression.text === "crypto"
          && callee.name.text === "getRandomValues",
      ),
    ).toEqual(["src/shared/requestId.ts"]);

    // Only the OAuth CSRF state nonce in GitHub App manifest creation uses crypto.randomUUID directly.
    expect(
      filesCalling(
        sourceFiles,
        (callee) =>
          (ts.isIdentifier(callee) && callee.text === "randomUUID")
          || (ts.isPropertyAccessExpression(callee) && callee.name.text === "randomUUID"),
      ),
    ).toEqual(["src/github-connection/appManifest.ts"]);
  });

  test("zero literal text or upload size limits remain outside src/shared/limits.ts", () => {
    const outsideLimits = sourceFiles.filter((file) => file.rel !== "src/shared/limits.ts");
    expect(SHARED_LIMIT_VALUES.has(REGISTER_PAGE_SIZE)).toBe(true);
    expect(SHARED_LIMIT_VALUES.has(BODY_LIMIT_1K)).toBe(true);
    expect(SHARED_LIMIT_VALUES.has(TITLE_MAX)).toBe(true);

    const jsxLiteralMaxLength: string[] = [];
    const literalTextValidatorCalls: string[] = [];
    const literalCodePointComparisons: string[] = [];
    const literalLimitConsts: string[] = [];

    for (const file of outsideLimits) {
      walkAst(file.ast, (node) => {
        if (
          ts.isJsxAttribute(node)
          && ts.isIdentifier(node.name)
          && node.name.text === "maxLength"
          && node.initializer !== undefined
          && ts.isJsxExpression(node.initializer)
          && node.initializer.expression !== undefined
          && evaluateNumericLiteralExpr(node.initializer.expression) !== null
        ) {
          jsxLiteralMaxLength.push(formatHit(file, node));
          return;
        }

        if (ts.isCallExpression(node) && node.arguments.length >= 2) {
          const calleeName = ts.isIdentifier(node.expression)
            ? node.expression.text
            : ts.isPropertyAccessExpression(node.expression)
              ? node.expression.name.text
              : "";
          const limitArg = node.arguments[1];
          if (TEXT_VALIDATOR_CALLEES.has(calleeName) && limitArg !== undefined && evaluateNumericLiteralExpr(limitArg) !== null) {
            literalTextValidatorCalls.push(formatHit(file, node));
            return;
          }
        }

        if (ts.isBinaryExpression(node) && COMPARISON_OPERATORS.has(node.operatorToken.kind)) {
          const leftVal = evaluateNumericLiteralExpr(node.left);
          const rightVal = evaluateNumericLiteralExpr(node.right);
          const comparesCodePointsToSharedLimit =
            (isCodePointLengthExpr(node.left) && rightVal !== null && SHARED_LIMIT_VALUES.has(rightVal))
            || (isCodePointLengthExpr(node.right) && leftVal !== null && SHARED_LIMIT_VALUES.has(leftVal));
          if (comparesCodePointsToSharedLimit) {
            literalCodePointComparisons.push(formatHit(file, node));
            return;
          }
        }

        if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer !== undefined) {
          const numericValue = evaluateNumericLiteralExpr(node.initializer);
          if (numericValue !== null && SHARED_LIMIT_VALUES.has(numericValue)) {
            const key = `${file.rel}:${node.name.text}`;
            if (!ALLOWED_NON_LIMIT_NUMERIC_CONSTS.has(key)) {
              literalLimitConsts.push(formatHit(file, node));
            }
          }
        }
      });
    }

    expect(jsxLiteralMaxLength).toEqual([]);
    expect(literalTextValidatorCalls).toEqual([]);
    expect(literalCodePointComparisons).toEqual([]);
    expect(literalLimitConsts).toEqual([]);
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
    // Reject any Rust expression the parser does not fully understand rather than truncating via parseInt.
    expect(() => evaluateRustUsizeExpr("256 * 1024 + 2048", "test")).toThrow(/Unsupported usize expression/);
    expect(() => evaluateRustUsizeExpr("8 * 1024 * 1024 + 1", "test")).toThrow(/Unsupported usize expression/);
    expect(() => evaluateRustUsizeExpr("120usize", "test")).toThrow(/Unsupported usize expression/);
    expect(() => evaluateRustUsizeExpr("crate::control_register::TITLE_MAX", "test")).toThrow(
      /Unsupported usize expression/,
    );

    expect(SCANNER_NAME_MAX).toBe(
      parseRustUsizeConst("apps/api/crates/controls/src/vulnerabilities/constants.rs", "SCANNER_NAME_MAX", {
        "crate::control_register::program_scope::NAME_LIMIT": {
          relativePath: "apps/api/crates/controls/src/control_register/program_scope.rs",
          constName: "NAME_LIMIT",
        },
      }),
    );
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
    expect(REGISTER_PAGE_SIZE).toBe(
      parseRustUsizeConst("apps/api/crates/controls/src/evidence_documents.rs", "PAGE_SIZE"),
    );
  });
});
