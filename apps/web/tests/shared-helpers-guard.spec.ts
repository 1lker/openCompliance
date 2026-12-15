import { expect, test } from "@playwright/test";
import { readdirSync, readFileSync } from "node:fs";
import { join, posix, relative } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import * as sharedDecoders from "../src/shared/decoders";
import * as sharedLimits from "../src/shared/limits";
import {
  evaluateRustUsizeExpr,
  parseRustUsizeConst,
  parseRustUsizeConstFromSource,
  type RustConstAliasTarget,
} from "./rustConstParser";

const webRoot = fileURLToPath(new URL("..", import.meta.url));
const repoRoot = join(webRoot, "..", "..");
const srcRoot = join(webRoot, "src");

const SCAN_ANCHOR_FILES = [
  "src/shared/limits.ts",
  "src/controls/ControlDefinitionForm.tsx",
] as const;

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
  return out;
}

let cachedSourceFiles: readonly SourceFile[] | undefined;

function getSourceFiles(): readonly SourceFile[] {
  if (!cachedSourceFiles) {
    const files = collectSourceFiles(srcRoot);
    files.sort((a, b) => a.rel.localeCompare(b.rel));
    cachedSourceFiles = files;
  }
  return cachedSourceFiles;
}

function assertScanCoverage(files: readonly SourceFile[]): void {
  const rels = new Set(files.map((file) => file.rel));
  expect(files.some((file) => file.rel.endsWith(".ts")), "scanned at least one .ts source file").toBe(true);
  expect(files.some((file) => file.rel.endsWith(".tsx")), "scanned at least one .tsx source file").toBe(true);
  for (const anchor of SCAN_ANCHOR_FILES) {
    expect(rels.has(anchor), `scanned anchor file ${anchor}`).toBe(true);
  }
}

function walkAst(node: ts.Node, visit: (node: ts.Node) => void): void {
  visit(node);
  ts.forEachChild(node, (child) => walkAst(child, visit));
}

function walkRuntimeAst(node: ts.Node, visit: (node: ts.Node) => void): void {
  if (
    ts.isTypeNode(node)
    || ts.isTypeAliasDeclaration(node)
    || ts.isInterfaceDeclaration(node)
    || ts.isTypeParameterDeclaration(node)
  ) {
    return;
  }
  visit(node);
  const skippedName =
    ts.isPropertyAssignment(node)
    || ts.isPropertyDeclaration(node)
    || ts.isPropertySignature(node)
    || ts.isMethodDeclaration(node)
    || ts.isGetAccessorDeclaration(node)
    || ts.isSetAccessorDeclaration(node)
      ? node.name
      : undefined;
  ts.forEachChild(node, (child) => {
    if (child === skippedName) return;
    walkRuntimeAst(child, visit);
  });
}

function formatHit(file: SourceFile, node: ts.Node): string {
  const line = file.ast.getLineAndCharacterOfPosition(node.getStart(file.ast)).line + 1;
  return `${file.rel}:${line}: ${(file.lines[line - 1] ?? "").trim()}`;
}

function unwrapNode(node: ts.Node): ts.Node {
  let current = node;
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

function collectBoundIdentifiers(name: ts.BindingName, out: string[] = []): string[] {
  if (ts.isIdentifier(name)) {
    out.push(name.text);
    return out;
  }
  for (const element of name.elements) {
    if (ts.isBindingElement(element)) collectBoundIdentifiers(element.name, out);
  }
  return out;
}

function enclosingVariableStatement(decl: ts.VariableDeclaration): ts.VariableStatement | undefined {
  return ts.isVariableDeclarationList(decl.parent) && ts.isVariableStatement(decl.parent.parent)
    ? decl.parent.parent
    : undefined;
}

function isFunctionOrClassExpr(expr: ts.Expression): boolean {
  const inner = unwrapNode(expr);
  return ts.isArrowFunction(inner) || ts.isFunctionExpression(inner) || ts.isClassExpression(inner);
}

function filesDefiningName(files: readonly SourceFile[], names: ReadonlySet<string>): string[] {
  const found = new Set<string>();
  for (const file of files) {
    walkAst(file.ast, (node) => {
      if (ts.isFunctionDeclaration(node) && node.name && names.has(node.name.text)) {
        found.add(file.rel);
        return;
      }
      if ((ts.isClassDeclaration(node) || ts.isClassExpression(node)) && node.name && names.has(node.name.text)) {
        found.add(file.rel);
        return;
      }
      if (!ts.isVariableDeclaration(node)) return;
      const stmt = enclosingVariableStatement(node);
      const isExported = stmt?.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword) ?? false;
      const isTopLevel = stmt !== undefined && ts.isSourceFile(stmt.parent);
      if (isExported || isTopLevel) {
        for (const boundName of collectBoundIdentifiers(node.name)) {
          if (names.has(boundName)) found.add(file.rel);
        }
        return;
      }
      if (
        ts.isIdentifier(node.name)
        && names.has(node.name.text)
        && node.initializer !== undefined
        && isFunctionOrClassExpr(node.initializer)
      ) {
        found.add(file.rel);
      }
    });
  }
  return [...found].sort();
}

// Verified compatibility re-exports of shared helpers or error classes originating directly from `src/shared/*`.
const ALLOWED_SHARED_REEXPORTS: Readonly<Record<string, { source: string; reason: string }>> = {
  "src/api.ts:ApiError": { source: "src/shared/apiError", reason: "compatibility re-export for api.ts consumers" },
  "src/api.ts:isNonNegativeSafeInteger": { source: "src/shared/decoders", reason: "compatibility re-export for api.ts consumers" },
  "src/api.ts:isRecord": { source: "src/shared/decoders", reason: "compatibility re-export for api.ts consumers" },
  "src/assignment-members/transport.ts:isValidMemberId": { source: "src/shared/decoders", reason: "compatibility alias of isValidId" },
  "src/controls/prowlerEvidenceTransport.ts:createProwlerRequestId": { source: "src/shared/requestId", reason: "compatibility alias of createRequestId" },
  "src/controls/transport.ts:ControlApiError": { source: "src/shared/apiError", reason: "compatibility alias of ApiError" },
  "src/data/queryClient.ts:sessionScopeKey": { source: "src/shared/access", reason: "compatibility re-export for query callers" },
  "src/program-scope/transport.ts:trimProgramText": { source: "src/shared/decoders", reason: "compatibility re-export for program-scope callers" },
  "src/remediation/remediationTransport.ts:RemediationApiError": { source: "src/shared/apiError", reason: "compatibility alias of ApiError" },
  "src/remediation/transport.ts:RemediationApiError": { source: "src/shared/apiError", reason: "compatibility alias of ApiError" },
  "src/remediation/transport.ts:readErrorCode": { source: "src/shared/apiError", reason: "compatibility re-export for remediation callers" },
  "src/requestTimeout.ts:REQUEST_TIMEOUT_MS": { source: "src/shared/timeouts", reason: "compatibility re-export for legacy requestTimeout module" },
  "src/requestTimeout.ts:withRequestTimeout": { source: "src/shared/timeouts", reason: "compatibility re-export for legacy requestTimeout module" },
  "src/workspace-session/selectors.ts:sameAccess": { source: "src/shared/access", reason: "compatibility re-export for session callers" },
};

// Permitted domain `*ApiError` classes that may be re-exported within their own feature folder.
const ALLOWED_DOMAIN_API_ERRORS: Readonly<Record<string, { featureDir: string; definingFile: string }>> = {
  EngagementApiError: { featureDir: "src/audit-engagements/", definingFile: "src/audit-engagements/types.ts" },
  GovernanceApiError: { featureDir: "src/internal-audits/", definingFile: "src/internal-audits/types.ts" },
  ProwlerRegisterApiError: { featureDir: "src/prowler-scans/", definingFile: "src/prowler-scans/prowlerRegisterTransport.ts" },
  VulnerabilityApiError: { featureDir: "src/vulnerabilities/", definingFile: "src/vulnerabilities/transport.ts" },
  ChangeApiError: { featureDir: "src/change-records/", definingFile: "src/change-records/transport.ts" },
};

function resolveRelativeModule(fromRel: string, specifier: string): string {
  if (!specifier.startsWith(".")) return specifier;
  return posix.normalize(posix.join(posix.dirname(fromRel), specifier)).replace(/\.(?:ts|tsx)$/, "");
}

function findDisallowedSharedExports(
  files: readonly SourceFile[],
  guardedNames: ReadonlySet<string>,
): { disallowed: string[]; reexportHits: Map<string, number> } {
  const disallowed: string[] = [];
  const reexportHits = new Map<string, number>();

  for (const file of files) {
    if (file.rel.startsWith("src/shared/")) continue;

    const importedSources = new Map<string, string>();
    for (const stmt of file.ast.statements) {
      if (
        !ts.isImportDeclaration(stmt)
        || !ts.isStringLiteral(stmt.moduleSpecifier)
        || !stmt.importClause
        || stmt.importClause.isTypeOnly
      ) {
        continue;
      }
      const resolved = resolveRelativeModule(file.rel, stmt.moduleSpecifier.text);
      const bindings = stmt.importClause.namedBindings;
      if (bindings && ts.isNamedImports(bindings)) {
        for (const spec of bindings.elements) {
          if (!spec.isTypeOnly) importedSources.set(spec.name.text, resolved);
        }
      }
    }

    walkAst(file.ast, (node) => {
      if (!ts.isExportDeclaration(node) || node.isTypeOnly) return;

      if (!node.exportClause || ts.isNamespaceExport(node.exportClause)) {
        if (node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
          if (resolveRelativeModule(file.rel, node.moduleSpecifier.text).startsWith("src/shared/")) {
            disallowed.push(formatHit(file, node));
          }
        }
        return;
      }
      if (!ts.isNamedExports(node.exportClause)) return;

      const directSource =
        node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)
          ? resolveRelativeModule(file.rel, node.moduleSpecifier.text)
          : undefined;

      for (const spec of node.exportClause.elements) {
        if (spec.isTypeOnly) continue;
        const exportedName = spec.name.text;
        if (!guardedNames.has(exportedName) && !/ApiError$/.test(exportedName)) continue;

        const localName = (spec.propertyName ?? spec.name).text;
        const actualSource = directSource ?? importedSources.get(localName) ?? "<local>";

        const domainError = ALLOWED_DOMAIN_API_ERRORS[exportedName];
        if (
          domainError
          && localName === exportedName
          && file.rel.startsWith(domainError.featureDir)
          && (
            actualSource.startsWith(domainError.featureDir)
            || (actualSource === "<local>" && file.rel === domainError.definingFile)
          )
        ) {
          continue;
        }

        const allowKey = `${file.rel}:${exportedName}`;
        const allowed = ALLOWED_SHARED_REEXPORTS[allowKey];
        if (allowed && actualSource === allowed.source) {
          reexportHits.set(allowKey, (reexportHits.get(allowKey) ?? 0) + 1);
        } else {
          disallowed.push(formatHit(file, spec));
        }
      }
    });
  }

  return { disallowed, reexportHits };
}

function classNameOf(node: ts.ClassLikeDeclaration): string | undefined {
  if (node.name) return node.name.text;
  if (ts.isVariableDeclaration(node.parent) && ts.isIdentifier(node.parent.name)) {
    return node.parent.name.text;
  }
  return undefined;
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

function isGlobalMemberCall(callee: ts.LeftHandSideExpression, owner: string, method: string): boolean {
  const expr = unwrapNode(callee);
  if (!ts.isPropertyAccessExpression(expr) || expr.name.text !== method) return false;
  const receiver = unwrapNode(expr.expression);
  if (ts.isIdentifier(receiver)) return receiver.text === owner;
  if (ts.isPropertyAccessExpression(receiver) && receiver.name.text === owner) {
    const root = unwrapNode(receiver.expression);
    return ts.isIdentifier(root) && (root.text === "globalThis" || root.text === "window" || root.text === "self");
  }
  return false;
}

function filesCalling(
  files: readonly SourceFile[],
  predicate: (callee: ts.LeftHandSideExpression) => boolean,
): string[] {
  const found = new Set<string>();
  for (const file of files) {
    walkAst(file.ast, (node) => {
      if (ts.isCallExpression(node) && predicate(node.expression)) found.add(file.rel);
    });
  }
  return [...found].sort();
}

function evaluateNumericLiteralExpr(node: ts.Node): number | null {
  const inner = unwrapNode(node);
  if (ts.isNumericLiteral(inner)) {
    const value = Number(inner.text.replaceAll("_", ""));
    return Number.isSafeInteger(value) ? value : null;
  }
  if (
    ts.isPrefixUnaryExpression(inner)
    && (inner.operator === ts.SyntaxKind.MinusToken || inner.operator === ts.SyntaxKind.PlusToken)
  ) {
    const operand = evaluateNumericLiteralExpr(inner.operand);
    if (operand === null) return null;
    const result = inner.operator === ts.SyntaxKind.MinusToken ? -operand : operand;
    return Number.isSafeInteger(result) ? result : null;
  }
  if (ts.isBinaryExpression(inner)) {
    const left = evaluateNumericLiteralExpr(inner.left);
    const right = evaluateNumericLiteralExpr(inner.right);
    if (left === null || right === null) return null;
    let result: number | null = null;
    switch (inner.operatorToken.kind) {
      case ts.SyntaxKind.AsteriskToken: result = left * right; break;
      case ts.SyntaxKind.AsteriskAsteriskToken: result = right >= 0 && right <= 53 ? left ** right : null; break;
      case ts.SyntaxKind.PlusToken: result = left + right; break;
      case ts.SyntaxKind.MinusToken: result = left - right; break;
      case ts.SyntaxKind.LessThanLessThanToken: result = right >= 0 && right <= 30 ? left << right : null; break;
      default: return null;
    }
    return result !== null && Number.isSafeInteger(result) ? result : null;
  }
  return null;
}

const COMPARISON_OPERATORS = new Set<ts.SyntaxKind>([
  ts.SyntaxKind.LessThanToken,
  ts.SyntaxKind.LessThanEqualsToken,
  ts.SyntaxKind.GreaterThanToken,
  ts.SyntaxKind.GreaterThanEqualsToken,
]);

const TEXT_VALIDATOR_CALLEES = new Set(["isValidText", "isTrimmedText", "isBoundedText", "validText"]);
const LENGTH_OR_SIZE_PROPS = new Set(["length", "size", "byteLength"]);
const CAP_CONST_NAME_PATTERN = /(?:MAX_|_MAX$|LIMIT|_BYTES$|_LENGTH$)/;

function isLengthOrSizeExpr(node: ts.Node): boolean {
  const inner = unwrapNode(node);
  if (ts.isPropertyAccessExpression(inner) && LENGTH_OR_SIZE_PROPS.has(inner.name.text)) return true;
  if (ts.isCallExpression(inner)) {
    const callee = unwrapNode(inner.expression);
    return (ts.isIdentifier(callee) && callee.text === "codePointLength")
      || (ts.isPropertyAccessExpression(callee) && callee.name.text === "codePointLength");
  }
  return false;
}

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

// Verified non-API cap collisions in limit-enforcement positions (each distinct from src/shared/limits.ts).
const ALLOWED_LIMIT_COLLISIONS: Readonly<Record<string, string>> = {
  "src/activity/filters.ts:compare:256": "Activity target ID length cap (not RETENTION_RECORD_ID_MAX)",
  "src/audit-engagements/githubWindowTransport.ts:compare:256": "GitHub window check ID length cap (not RETENTION_RECORD_ID_MAX)",
  "src/azure-devops-connection/model.ts:compare:64": "RFC 5321 email local-part length cap (not ID_MAX)",
  "src/bitbucket-connection/transport.ts:compare:256": "Bitbucket branch name length cap (not RETENTION_RECORD_ID_MAX)",
  "src/controls/prowlerEvidenceTransport.ts:const:WIRE_IDENTIFIER_MAX": "Prowler wire metadata identifier cap in chars (not RETENTION_RECORD_ID_MAX)",
  "src/controls/prowlerEvidenceTransport.ts:const:WIRE_NOTE_MAX": "Prowler wire metadata note cap in chars (not BODY_LIMIT_1K)",
  "src/gitlab-connection/transport.ts:compare:255": "GitLab provider username max length (not OIDC_SUBJECT_MAX_BYTES)",
  "src/google-workspace/transport.ts:const:MAX_ID_LENGTH": "Google Directory entity ID cap (not CUSTOM_RULE_ID_MAX)",
  "src/mongodb-atlas-connection/catalog.ts:compare:256": "MongoDB Atlas client_id RFC 7617 length cap (not RETENTION_RECORD_ID_MAX)",
  "src/render-connection/rules.ts:compare:128": "Render provider owner/org identifier cap (not CUSTOM_RULE_ID_MAX)",
};

function findLiteralLimits(
  files: readonly SourceFile[],
): { unexpected: string[]; collisionHits: Map<string, number> } {
  const unexpected: string[] = [];
  const collisionHits = new Map<string, number>();

  const record = (file: SourceFile, node: ts.Node, suffix: string, value: number) => {
    const key = `${file.rel}:${suffix}`;
    if (key in ALLOWED_LIMIT_COLLISIONS) {
      collisionHits.set(key, (collisionHits.get(key) ?? 0) + 1);
      return;
    }
    unexpected.push(`${formatHit(file, node)} [= ${value}]`);
  };

  for (const file of files) {
    walkRuntimeAst(file.ast, (node) => {
      if (
        ts.isJsxAttribute(node)
        && ts.isIdentifier(node.name)
        && node.name.text === "maxLength"
        && node.initializer !== undefined
        && ts.isJsxExpression(node.initializer)
        && node.initializer.expression !== undefined
      ) {
        const value = evaluateNumericLiteralExpr(node.initializer.expression);
        if (value !== null) record(file, node, `maxLength:${value}`, value);
        return;
      }

      if (ts.isCallExpression(node) && node.arguments.length >= 2) {
        const callee = unwrapNode(node.expression);
        const calleeName = ts.isIdentifier(callee)
          ? callee.text
          : ts.isPropertyAccessExpression(callee)
            ? callee.name.text
            : "";
        if (TEXT_VALIDATOR_CALLEES.has(calleeName)) {
          const value = evaluateNumericLiteralExpr(node.arguments[1]!);
          if (value !== null) record(file, node, `validator:${value}`, value);
          return;
        }
        if (
          ts.isPropertyAccessExpression(callee)
          && callee.name.text === "slice"
          && evaluateNumericLiteralExpr(node.arguments[0]!) === 0
        ) {
          const value = evaluateNumericLiteralExpr(node.arguments[1]!);
          if (value !== null && SHARED_LIMIT_VALUES.has(value)) record(file, node, `slice:${value}`, value);
          return;
        }
      }

      if (ts.isBinaryExpression(node) && COMPARISON_OPERATORS.has(node.operatorToken.kind)) {
        const leftVal = evaluateNumericLiteralExpr(node.left);
        const rightVal = evaluateNumericLiteralExpr(node.right);
        const value = isLengthOrSizeExpr(node.left) && rightVal !== null
          ? rightVal
          : isLengthOrSizeExpr(node.right) && leftVal !== null
            ? leftVal
            : null;
        if (value !== null && SHARED_LIMIT_VALUES.has(value)) record(file, node, `compare:${value}`, value);
        return;
      }

      if (
        ts.isVariableDeclaration(node)
        && ts.isIdentifier(node.name)
        && node.initializer !== undefined
        && ts.isVariableDeclarationList(node.parent)
        && (node.parent.flags & ts.NodeFlags.Const) !== 0
        && CAP_CONST_NAME_PATTERN.test(node.name.text)
      ) {
        const value = evaluateNumericLiteralExpr(node.initializer);
        if (value !== null && SHARED_LIMIT_VALUES.has(value)) record(file, node, `const:${node.name.text}`, value);
      }
    });
  }

  return { unexpected, collisionHits };
}

type OpenApiProperty = {
  maxLength?: number;
  minLength?: number;
  maxItems?: number;
  minimum?: number;
  maximum?: number;
  default?: number;
};

type OpenApiSchema = { properties?: Record<string, OpenApiProperty>; allOf?: OpenApiSchema[] };

type OpenApiDoc = {
  "x-api-limits": Record<string, number>;
  components: {
    schemas: Record<string, OpenApiSchema>;
  };
};

/** A property of a schema, also when the schema composes its properties with `allOf` (a flattened Rust struct). */
function schemaProperty(schema: OpenApiSchema | undefined, name: string): OpenApiProperty | undefined {
  if (!schema) return undefined;
  return schema.properties?.[name] ?? schema.allOf?.map((part) => schemaProperty(part, name)).find(Boolean);
}

test.describe("shared web helpers structural and contract guards", () => {
  test.describe.configure({ mode: "default" });

  test("each shared helper lives once in apps/web/src/shared/*", () => {
    const sourceFiles = getSourceFiles();
    assertScanCoverage(sourceFiles);

    const exportedDecoderNames = Object.keys(sharedDecoders).sort();
    expect(exportedDecoderNames).toEqual([
      "codePointLength",
      "isBoundedText",
      "isHandoverNote",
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
      "isPlainRecord", "isStateRecord", "isNonNegativeSafeInt", "isNonNegativeInt",
      "isTime", "isValidTimestamp", "isNullableTime", "isOptionalTime", "isOptionalTimestamp", "isValidMemberId",
    ]);
    const accessNames = new Set(["sameAccess", "sameMemberScope", "sessionScopeKey", "isOtherScope"]);
    const requestIdNames = new Set([
      "createRequestId", "newRequestId", "newMigrationRequestId", "dsrRequestId", "newChangeRequestId",
      "riskRequestId", "vulnerabilityRequestId", "newSuggestionRequestId", "createProwlerRequestId",
      "createReviewRequestId", "createAssignmentRequestId",
    ]);
    const apiErrorClassNames = new Set(["ApiError"]);
    const apiErrorHelperNames = new Set([
      "errorCodeFromPayload", "readErrorPayload", "readErrorCode", "readApiError", "readErrorReason",
      "isAuthError", "isAuthFailure", "isNotFoundError", "apiErrorCode",
    ]);
    const timeoutHelperNames = new Set(["withRequestTimeout"]);
    const timeoutConstNames = new Set([
      "SESSION_TIMEOUT_MS", "REMEDIATION_LOOKUP_TIMEOUT_MS", "REQUEST_TIMEOUT_MS", "EXTENDED_REQUEST_TIMEOUT_MS",
      "EXPORT_TIMEOUT_MS", "VERIFICATION_TIMEOUT_MS", "CONTROL_REQUEST_TIMEOUT_MS", "READ_TIMEOUT_MS",
      "PACKAGE_DOWNLOAD_TIMEOUT_MS",
    ]);

    expect(filesDefiningName(sourceFiles, decoderNamesAndAliases)).toEqual(["src/shared/decoders.ts"]);
    expect(filesDefiningName(sourceFiles, accessNames)).toEqual(["src/shared/access.ts"]);
    expect(filesDefiningName(sourceFiles, requestIdNames)).toEqual(["src/shared/requestId.ts"]);
    expect(filesDefiningName(sourceFiles, apiErrorClassNames)).toEqual(["src/shared/apiError.ts"]);
    expect(filesDefiningName(sourceFiles, apiErrorHelperNames)).toEqual(["src/shared/apiError.ts"]);

    // Only shared/timeouts.ts and remediation/transport.ts (RemediationTimeoutError wrapper) define withRequestTimeout.
    expect(filesDefiningName(sourceFiles, timeoutHelperNames)).toEqual([
      "src/remediation/transport.ts",
      "src/shared/timeouts.ts",
    ]);
    expect(filesDefiningName(sourceFiles, timeoutConstNames)).toEqual(["src/shared/timeouts.ts"]);

    // Reject unallowlisted export aliases or re-exports of guarded names (and verify every allowlisted re-export is hit).
    const allGuardedNames = new Set<string>([
      ...decoderNamesAndAliases, ...accessNames, ...requestIdNames,
      ...apiErrorClassNames, ...apiErrorHelperNames, ...timeoutHelperNames, ...timeoutConstNames,
    ]);
    const { disallowed, reexportHits } = findDisallowedSharedExports(sourceFiles, allGuardedNames);
    expect(disallowed).toEqual([]);
    expect(
      Object.fromEntries(Object.keys(ALLOWED_SHARED_REEXPORTS).map((key) => [key, reexportHits.get(key) ?? 0])),
    ).toEqual(
      Object.fromEntries(Object.keys(ALLOWED_SHARED_REEXPORTS).map((key) => [key, 1])),
    );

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

  test("page and SplitView scroll restoration share one settle time, time bound and user-scroll rule", () => {
    const sourceFiles = getSourceFiles();
    assertScanCoverage(sourceFiles);

    // The shared names, and the names the two local copies had before they were merged.
    const scrollRestoreNames = new Set([
      "SCROLL_RESTORE_SETTLE_MS", "SCROLL_RESTORE_TIMEOUT_MS", "SCROLL_EPSILON_PX", "USER_SCROLL_KEYS",
      "RESTORE_SETTLE_MS", "RESTORE_TIMEOUT_MS", "SHRUNK_SETTLE_MS",
    ]);
    expect(filesDefiningName(sourceFiles, scrollRestoreNames)).toEqual(["src/ui/scrollRestore.ts"]);
  });

  test("zero AbortSignal.timeout(...) literals or inline request-ID generators remain outside shared helpers", () => {
    const sourceFiles = getSourceFiles();
    assertScanCoverage(sourceFiles);

    expect(
      filesCalling(sourceFiles, (callee) => isGlobalMemberCall(callee, "AbortSignal", "timeout")),
    ).toEqual(["src/shared/timeouts.ts"]);

    expect(
      filesCalling(sourceFiles, (callee) => isGlobalMemberCall(callee, "crypto", "getRandomValues")),
    ).toEqual(["src/shared/requestId.ts"]);

    // Only the OAuth CSRF state nonce in GitHub App manifest creation uses crypto.randomUUID directly.
    expect(
      filesCalling(sourceFiles, (callee) => {
        const expr = unwrapNode(callee);
        return (ts.isIdentifier(expr) && expr.text === "randomUUID")
          || (ts.isPropertyAccessExpression(expr) && expr.name.text === "randomUUID");
      }),
    ).toEqual(["src/github-connection/appManifest.ts"]);
  });

  test("zero literal text or upload size limits remain outside src/shared/limits.ts", () => {
    const sourceFiles = getSourceFiles();
    assertScanCoverage(sourceFiles);
    const outsideLimits = sourceFiles.filter((file) => file.rel !== "src/shared/limits.ts");
    expect(outsideLimits.length).toBe(sourceFiles.length - 1);
    expect(SHARED_LIMIT_VALUES.has(sharedLimits.REGISTER_PAGE_SIZE)).toBe(true);
    expect(SHARED_LIMIT_VALUES.has(sharedLimits.BODY_LIMIT_1K)).toBe(true);
    expect(SHARED_LIMIT_VALUES.has(sharedLimits.TITLE_MAX)).toBe(true);

    const { unexpected, collisionHits } = findLiteralLimits(outsideLimits);
    expect(unexpected).toEqual([]);
    expect(
      Object.fromEntries(Object.keys(ALLOWED_LIMIT_COLLISIONS).map((key) => [key, collisionHits.get(key) ?? 0])),
    ).toEqual(
      Object.fromEntries(Object.keys(ALLOWED_LIMIT_COLLISIONS).map((key) => [key, 1])),
    );
  });

  test("a message that states a text limit takes the number from src/shared/limits.ts", () => {
    const sourceFiles = getSourceFiles();
    assertScanCoverage(sourceFiles);
    const textLimits = new Set<number>([
      sharedLimits.TITLE_MAX, sharedLimits.TEXT_MAX, sharedLimits.LONG_CONTENT_MAX, sharedLimits.SHORT_REASON_MAX,
      sharedLimits.SCOPE_NAME_MAX, sharedLimits.SCOPE_DESCRIPTION_MAX,
    ]);
    // Screens another change owns, with how many such messages each still has. Entries may only be removed or lowered.
    const pendingFiles: Readonly<Record<string, number>> = {
      "src/external-findings/helpers.ts": 3,
      "src/members/HandoverDrawer.tsx": 1,
      "src/settings/WorkspaceNameDialog.tsx": 1,
    };
    const stated = /(\d{1,3}(?:,\d{3})+|\d+)\s+(?:characters|chars)\b/g;
    const unexpected: string[] = [];
    const pendingHits = new Map<string, number>();
    for (const file of sourceFiles) {
      if (file.rel === "src/shared/limits.ts") continue;
      walkRuntimeAst(file.ast, (node) => {
        const text = ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateHead(node)
          || ts.isTemplateMiddle(node) || ts.isTemplateTail(node) || ts.isJsxText(node)
          ? node.text
          : undefined;
        if (text === undefined) return;
        for (const match of text.matchAll(stated)) {
          if (!textLimits.has(Number(match[1]!.replaceAll(",", "")))) continue;
          if (file.rel in pendingFiles) pendingHits.set(file.rel, (pendingHits.get(file.rel) ?? 0) + 1);
          else unexpected.push(`${formatHit(file, node)} [${match[0]}]`);
        }
      });
    }
    expect(unexpected).toEqual([]);
    expect(Object.fromEntries(pendingHits)).toEqual(pendingFiles);
  });

  test("shared web limits match apps/web/openapi.json x-api-limits and schema constraints", () => {
    const openapi = JSON.parse(readFileSync(join(webRoot, "openapi.json"), "utf8")) as OpenApiDoc;
    const xApiLimits = openapi["x-api-limits"];
    const schemas = openapi.components.schemas;

    expect(sharedLimits.API_LIMITS).toEqual(xApiLimits);
    const apiLimitsProps = schemas.ApiLimits?.properties ?? {};
    for (const [key, value] of Object.entries(sharedLimits.API_LIMITS)) {
      const prop = apiLimitsProps[key];
      expect(prop?.minimum, `ApiLimits.${key}.minimum`).toBe(value);
      expect(prop?.maximum, `ApiLimits.${key}.maximum`).toBe(value);
      expect(prop?.default, `ApiLimits.${key}.default`).toBe(value);
    }

    const namedLimits: readonly [string, number][] = [
      ["idMax", sharedLimits.ID_MAX],
      ["titleMax", sharedLimits.TITLE_MAX],
      ["textMax", sharedLimits.TEXT_MAX],
      ["externalCodeMax", sharedLimits.EXTERNAL_CODE_MAX],
      ["emailMax", sharedLimits.EMAIL_MAX],
      ["bodyLimit1k", sharedLimits.BODY_LIMIT_1K],
      ["bodyLimit2k", sharedLimits.BODY_LIMIT_2K],
      ["bodyLimit8k", sharedLimits.BODY_LIMIT_8K],
      ["bodyLimit16k", sharedLimits.BODY_LIMIT_16K],
      ["bodyLimit", sharedLimits.BODY_LIMIT],
      ["bodyLimit64k", sharedLimits.BODY_LIMIT_64K],
      ["bodyLimit256k", sharedLimits.BODY_LIMIT_256K],
      ["bodyLimit2m", sharedLimits.BODY_LIMIT_2M],
      ["bodyLimit2m", sharedLimits.CONTROL_IMPORT_MAX_BYTES],
      ["bodyLimit3m", sharedLimits.BODY_LIMIT_3M],
    ];
    for (const [key, value] of namedLimits) {
      expect(value, `x-api-limits.${key}`).toBe(xApiLimits[key]);
    }

    const schemaConstraints: readonly [string, string, "maxLength" | "maxItems", number][] = [
      ["AddMember", "oidcSubject", "maxLength", sharedLimits.OIDC_SUBJECT_MAX_BYTES],
      ["AddMember", "contactEmail", "maxLength", sharedLimits.EMAIL_MAX],
      ["AddMember", "displayName", "maxLength", sharedLimits.TITLE_MAX],
      ["AddMember", "newMemberId", "maxLength", sharedLimits.ID_MAX],
      ["AttachFrameworkReference", "edition", "maxLength", sharedLimits.FRAMEWORK_EDITION_MAX],
      ["AttachFrameworkReference", "referenceCode", "maxLength", sharedLimits.EXTERNAL_CODE_MAX],
      ["CreateScopeEntry", "name", "maxLength", sharedLimits.SCOPE_NAME_MAX],
      ["ReviseScopeEntry", "name", "maxLength", sharedLimits.SCOPE_NAME_MAX],
      ["CreateScopeEntry", "description", "maxLength", sharedLimits.SCOPE_DESCRIPTION_MAX],
      ["ReviseScopeEntry", "description", "maxLength", sharedLimits.SCOPE_DESCRIPTION_MAX],
      ["CreateProcessingActivity", "name", "maxLength", sharedLimits.TITLE_MAX],
      ["CreateProcessingActivity", "purpose", "maxLength", sharedLimits.TEXT_MAX],
      ["RecordDpia", "description", "maxLength", sharedLimits.LONG_CONTENT_MAX],
      ["RecordDpia", "dpoAdvice", "maxLength", sharedLimits.LONG_CONTENT_MAX],
      ["RecordDpia", "measures", "maxLength", sharedLimits.LONG_CONTENT_MAX],
      ["RecordDpia", "necessityAndProportionality", "maxLength", sharedLimits.LONG_CONTENT_MAX],
      ["PeriodPreviewRequest", "records", "maxItems", sharedLimits.SELECTION_LIST_MAX],
      ["AttachGitHubWindowSample", "samples", "maxItems", sharedLimits.SELECTION_LIST_MAX],
      ["CreateProgramRisk", "scopeEntryIds", "maxItems", sharedLimits.LINKED_ITEMS_MAX],
      ["StatementEntry", "frameworkCitations", "maxItems", sharedLimits.LINKED_ITEMS_MAX],
      ["CreateVulnerability", "references", "maxItems", sharedLimits.LINKED_ITEMS_MAX],
    ];
    for (const [schemaName, propName, keyword, expected] of schemaConstraints) {
      expect(schemas[schemaName]?.properties?.[propName]?.[keyword], `${schemaName}.${propName}.${keyword}`).toBe(expected);
    }
  });

  test("the record forms refuse text over the same limit the request schema states", () => {
    const openapi = JSON.parse(readFileSync(join(webRoot, "openapi.json"), "utf8")) as OpenApiDoc;
    const schemas = openapi.components.schemas;
    // Each field a control, risk, policy, engagement, exception, remediation or statement form checks, with the shared
    // limit that form checks it against. The scope entry's name and description are pinned in the test above.
    const formFields: readonly [string, string, number][] = [
      ["ControlDefinition", "title", sharedLimits.TITLE_MAX],
      ["ControlDefinition", "objective", sharedLimits.TEXT_MAX],
      ["ControlDefinition", "scope", sharedLimits.TEXT_MAX],
      ["ControlDefinition", "applicabilityRationale", sharedLimits.TEXT_MAX],
      ["CreateProgramRisk", "title", sharedLimits.TITLE_MAX],
      ["CreateProgramRisk", "riskStatement", sharedLimits.TEXT_MAX],
      ["ReviseProgramRisk", "title", sharedLimits.TITLE_MAX],
      ["ReviseProgramRisk", "riskStatement", sharedLimits.TEXT_MAX],
      ["RiskTreatment", "rationale", sharedLimits.TEXT_MAX],
      ["CreatePolicy", "title", sharedLimits.TITLE_MAX],
      ["CreatePolicy", "content", sharedLimits.LONG_CONTENT_MAX],
      ["RevisePolicy", "title", sharedLimits.TITLE_MAX],
      ["RevisePolicy", "content", sharedLimits.LONG_CONTENT_MAX],
      ["RevisePolicy", "changeReason", sharedLimits.TEXT_MAX],
      ["CreateAuditEngagement", "title", sharedLimits.TITLE_MAX],
      ["ProposeException", "reason", sharedLimits.TEXT_MAX],
      ["DecideException", "reason", sharedLimits.TEXT_MAX],
      ["AssignRemediationTask", "dueReason", sharedLimits.TEXT_MAX],
      ["SendBackRemediationFix", "reason", sharedLimits.TEXT_MAX],
      ["CloseRemediationTask", "note", sharedLimits.TEXT_MAX],
      ["CreateApplicabilityStatement", "title", sharedLimits.TITLE_MAX],
    ];
    for (const [schemaName, propName, limit] of formFields) {
      expect(schemaProperty(schemas[schemaName], propName)?.maxLength, `${schemaName}.${propName}.maxLength`).toBe(limit);
    }
  });

  test("shared web limits not yet in openapi.json match their Rust API constants", () => {
    for (const unsupported of ["256 * 1024 + 2048", "8 * 1024 * 1024 + 1", "120usize", "_120", "120_", "1__000", "crate::control_register::TITLE_MAX"]) {
      expect(() => evaluateRustUsizeExpr(unsupported, "test"), unsupported).toThrow(/Unsupported usize expression/);
    }

    expect(
      parseRustUsizeConstFromSource(
        "// Previously: pub const MAX_BYTES: usize = 64 * 1024;\npub const MAX_BYTES: usize = 128 * 1024;",
        "test.rs",
        "MAX_BYTES",
      ),
    ).toBe(128 * 1024);
    expect(
      parseRustUsizeConstFromSource(
        '/* outer /* inner */ pub const MAX_BYTES: usize = 64 * 1024; */\nlet s = "const MAX_BYTES: usize = 32 * 1024;";\npub const MAX_BYTES: usize = 128 * 1024;',
        "test.rs",
        "MAX_BYTES",
      ),
    ).toBe(128 * 1024);
    expect(() =>
      parseRustUsizeConstFromSource(
        "pub const MAX_BYTES: usize = 64 * 1024;\npub const MAX_BYTES: usize = 128 * 1024;",
        "test.rs",
        "MAX_BYTES",
      ),
    ).toThrow(/Duplicate `const MAX_BYTES: usize` definitions/);

    const rustLimits: readonly [number, string, string, Readonly<Record<string, RustConstAliasTarget>>?][] = [
      [
        sharedLimits.SCANNER_NAME_MAX,
        "apps/api/crates/controls/src/vulnerabilities/constants.rs",
        "SCANNER_NAME_MAX",
        {
          "crate::control_register::program_scope::NAME_LIMIT": {
            relativePath: "apps/api/crates/controls/src/control_register/program_scope.rs",
            constName: "NAME_LIMIT",
          },
        },
      ],
      [sharedLimits.PROWLER_MAX_REPORT_BYTES, "apps/api/crates/controls/src/control_register/prowler/report.rs", "MAX_REPORT_BYTES"],
      [sharedLimits.EVIDENCE_OBJECT_MAX_BYTES, "apps/api/crates/core/src/evidence_store.rs", "MAX_OBJECT_BYTES"],
      [sharedLimits.EVIDENCE_OBJECT_MAX_BYTES, "apps/api/crates/controls/src/control_register/applicability_statements/export.rs", "MAX_DOWNLOAD_BYTES"],
      [sharedLimits.GOOGLE_EXPORT_MAX_BYTES, "apps/api/crates/google-workspace/src/google_workspace/portable.rs", "MAX_BYTES"],
      [sharedLimits.SHORT_REASON_MAX, "apps/api/crates/github/src/github_repositories.rs", "MAX_REASON_CHARS"],
      [sharedLimits.SHORT_REASON_MAX, "apps/api/crates/bitbucket/src/bitbucket/constants.rs", "MAX_REASON_CHARS"],
      [sharedLimits.LONG_CONTENT_MAX, "apps/api/crates/controls/src/control_register/policies.rs", "CONTENT_MAX"],
      [sharedLimits.CUSTOM_RULE_ID_MAX, "apps/api/crates/controls/src/custom_rules.rs", "RULE_ID_MAX"],
      [sharedLimits.DOMAIN_MAX, "apps/api/crates/email-domain/src/email_domain/records.rs", "DOMAIN_MAX"],
      [sharedLimits.REGISTER_PAGE_SIZE, "apps/api/crates/controls/src/evidence_documents.rs", "PAGE_SIZE"],
      [sharedLimits.RETENTION_RECORD_ID_MAX, "apps/api/crates/audit/src/evidence_retention/types.rs", "MAX_RECORD_ID_LEN"],
      [sharedLimits.TRAINING_URL_MAX, "apps/api/crates/controls/src/training.rs", "URL_MAX"],
      [sharedLimits.TRAINING_REFERENCE_MAX, "apps/api/crates/controls/src/training.rs", "REFERENCE_MAX"],
    ];
    for (const [expected, relativePath, constName, aliases] of rustLimits) {
      expect(expected, `${relativePath}:${constName}`).toBe(parseRustUsizeConst(repoRoot, relativePath, constName, aliases));
    }
  });
});
