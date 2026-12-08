import { expect, test } from "@playwright/test";
import { readdirSync, readFileSync } from "node:fs";
import { join, posix, relative } from "node:path";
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

// Minimum file counts derived directly from `apps/web/src` (excluding `generated/`) at this head: 360 `.ts`, 575 `.tsx`.
const MIN_TS_SOURCE_FILES = 360;
const MIN_TSX_SOURCE_FILES = 575;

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

let cachedSourceFiles: readonly SourceFile[] | undefined;

function getSourceFiles(): readonly SourceFile[] {
  cachedSourceFiles ??= collectSourceFiles(srcRoot);
  return cachedSourceFiles;
}

function assertScanCoverage(files: readonly SourceFile[]): void {
  const tsCount = files.filter((file) => file.rel.endsWith(".ts")).length;
  const tsxCount = files.filter((file) => file.rel.endsWith(".tsx")).length;
  expect(tsCount, "scanned .ts source file count").toBeGreaterThanOrEqual(MIN_TS_SOURCE_FILES);
  expect(tsxCount, "scanned .tsx source file count").toBeGreaterThanOrEqual(MIN_TSX_SOURCE_FILES);
}

function walkAst(node: ts.Node, visit: (node: ts.Node) => void): void {
  visit(node);
  ts.forEachChild(node, (child) => walkAst(child, visit));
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
    if (ts.isBindingElement(element)) {
      collectBoundIdentifiers(element.name, out);
    }
  }
  return out;
}

function isExportedVariable(decl: ts.VariableDeclaration): boolean {
  const list = decl.parent;
  if (!ts.isVariableDeclarationList(list)) return false;
  const stmt = list.parent;
  if (!ts.isVariableStatement(stmt)) return false;
  return stmt.modifiers?.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword) ?? false;
}

const BOOLEAN_BINARY_OPERATORS = new Set<ts.SyntaxKind>([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
  ts.SyntaxKind.AmpersandAmpersandToken,
  ts.SyntaxKind.BarBarToken,
  ts.SyntaxKind.InstanceOfKeyword,
]);

function isBooleanComparisonExpr(expr: ts.Expression): boolean {
  const inner = unwrapNode(expr);
  if (ts.isPrefixUnaryExpression(inner) && inner.operator === ts.SyntaxKind.ExclamationToken) {
    return true;
  }
  return ts.isBinaryExpression(inner) && BOOLEAN_BINARY_OPERATORS.has(inner.operatorToken.kind);
}

// Verified non-exported local boolean flags that happen to share a guarded helper name.
const ALLOWED_LOCAL_GUARDED_BOOLEANS: Readonly<Record<string, string>> = {
  "src/controls/FocusedControl.tsx:isAuthFailure": "local boolean flag inside access-error callback",
  "src/controls/FocusedEvidenceRequest.tsx:isAuthFailure": "local boolean flag inside scope-rejection callback",
  "src/ui/layout/Page.tsx:isRecord": "local boolean flag checking page type === 'record'",
};

function filesDefiningName(
  files: readonly SourceFile[],
  names: ReadonlySet<string>,
  localBooleanHits?: Map<string, number>,
): string[] {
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
      if (ts.isVariableDeclaration(node)) {
        for (const boundName of collectBoundIdentifiers(node.name)) {
          if (!names.has(boundName)) continue;
          const allowKey = `${file.rel}:${boundName}`;
          if (
            allowKey in ALLOWED_LOCAL_GUARDED_BOOLEANS
            && !isExportedVariable(node)
            && node.initializer !== undefined
            && isBooleanComparisonExpr(node.initializer)
          ) {
            localBooleanHits?.set(allowKey, (localBooleanHits.get(allowKey) ?? 0) + 1);
            continue;
          }
          found.add(file.rel);
        }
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
          if (!spec.isTypeOnly) {
            importedSources.set(spec.name.text, resolved);
          }
        }
      }
    }

    walkAst(file.ast, (node) => {
      if (!ts.isExportDeclaration(node) || node.isTypeOnly) return;

      if (!node.exportClause || ts.isNamespaceExport(node.exportClause)) {
        if (node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
          const resolved = resolveRelativeModule(file.rel, node.moduleSpecifier.text);
          if (resolved.startsWith("src/shared/")) {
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
      if (ts.isCallExpression(node) && predicate(node.expression)) {
        found.add(file.rel);
      }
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
    const op = inner.operatorToken.kind;
    if (
      op !== ts.SyntaxKind.AsteriskToken
      && op !== ts.SyntaxKind.AsteriskAsteriskToken
      && op !== ts.SyntaxKind.PlusToken
      && op !== ts.SyntaxKind.MinusToken
      && op !== ts.SyntaxKind.LessThanLessThanToken
    ) {
      return null;
    }
    const left = evaluateNumericLiteralExpr(inner.left);
    const right = evaluateNumericLiteralExpr(inner.right);
    if (left === null || right === null) return null;
    let result: number;
    if (op === ts.SyntaxKind.AsteriskToken) {
      result = left * right;
    } else if (op === ts.SyntaxKind.AsteriskAsteriskToken) {
      if (right < 0 || right > 53) return null;
      result = left ** right;
    } else if (op === ts.SyntaxKind.PlusToken) {
      result = left + right;
    } else if (op === ts.SyntaxKind.MinusToken) {
      result = left - right;
    } else {
      if (right < 0 || right > 30) return null;
      result = left << right;
    }
    return Number.isSafeInteger(result) ? result : null;
  }
  return null;
}

function walkNumericExpressions(node: ts.Node, onExpr: (expr: ts.Node, value: number) => void): void {
  const value = evaluateNumericLiteralExpr(node);
  if (value !== null) {
    onExpr(node, value);
    return;
  }
  ts.forEachChild(node, (child) => walkNumericExpressions(child, onExpr));
}

function isJsxMaxLengthExpr(node: ts.Node): boolean {
  const parent = node.parent;
  if (!parent || !ts.isJsxExpression(parent) || parent.expression !== node) return false;
  const attr = parent.parent;
  return Boolean(attr && ts.isJsxAttribute(attr) && ts.isIdentifier(attr.name) && attr.name.text === "maxLength");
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

// Verified non-API-limit numeric literals whose value happens to coincide with an entry in `src/shared/limits.ts`.
// Each entry pins its exact occurrence count in that file so extra literals or dead entries fail the guard.
const ALLOWED_NON_LIMIT_NUMERALS: Readonly<Record<string, { count: number; reason: string }>> = {
  "src/EvidenceAccess.tsx:1000": { count: 1, reason: "object-URL revoke cleanup delay (ms)" },
  "src/api-tokens/ApiTokensView.tsx:120": { count: 2, reason: "table column widths (px)" },
  "src/appearance.tsx:160": { count: 1, reason: "minimum popover menu available height (px)" },
  "src/audit-engagements/helpers.ts:32": { count: 2, reason: "ASCII space (0x20) control-character boundary" },
  "src/azure-devops-connection/model.ts:64": { count: 1, reason: "RFC 5321 email local-part length cap" },
  "src/connectors/ConnectorTable.tsx:160": { count: 1, reason: "wide table column min-width (px)" },
  "src/controls/ControlProwlerEvidence.tsx:1000": { count: 1, reason: "object-URL revoke cleanup delay (ms)" },
  "src/controls/prowlerEvidenceTransport.ts:1024": { count: 1, reason: "WIRE_NOTE_MAX Prowler wire metadata note cap (chars)" },
  "src/data-subject-requests/DsrExportDialog.tsx:1000": { count: 1, reason: "object-URL revoke cleanup delay (ms)" },
  "src/entra-connection/EntraAccounts.tsx:32": { count: 1, reason: "table column width padding (px)" },
  "src/evidence-documents/transport.ts:1024": { count: 1, reason: "KIB byte-display unit divisor" },
  "src/framework-packs/FrameworkPacks.tsx:128": { count: 1, reason: "actions column width (px)" },
  "src/gitlab-connection/transport.ts:255": { count: 1, reason: "GitLab provider username max length" },
  "src/google-workspace/transport.ts:128": { count: 1, reason: "MAX_ID_LENGTH Google Directory entity ID cap" },
  "src/google-workspace/useGoogleWorkspaceConnector.ts:1000": { count: 1, reason: "object-URL revoke cleanup delay (ms)" },
  "src/handoff-package/useHandoffExports.ts:1000": { count: 1, reason: "object-URL revoke cleanup delay (ms)" },
  "src/heroku-connection/rules.ts:32": { count: 1, reason: "IPv4 CIDR /32 max prefix length" },
  "src/internal-audits/constants.ts:30": { count: 2, reason: "FedRAMP POA&M default remediation days (critical/high)" },
  "src/members/MemberTable.tsx:120": { count: 3, reason: "table column widths (px)" },
  "src/members/validation.ts:32": { count: 1, reason: "ASCII space (0x20) control-character lower bound" },
  "src/members/validation.ts:160": { count: 1, reason: "C1 control-character upper bound (0xa0)" },
  "src/migrations/MigrationReportView.tsx:1000": { count: 1, reason: "object-URL revoke cleanup delay (ms)" },
  "src/processing-activities/ProcessingActivityExportDialog.tsx:1000": { count: 1, reason: "object-URL revoke cleanup delay (ms)" },
  "src/processing-activities/ProcessingActivityExportDialog.tsx:1024": { count: 2, reason: "KB byte-formatter display unit divisor" },
  "src/prowler-scans/ProwlerFindingVerificationDrawer.tsx:1000": { count: 1, reason: "object-URL revoke cleanup delay (ms)" },
  "src/prowler-scans/ProwlerSourceRegion.tsx:1000": { count: 1, reason: "object-URL revoke cleanup delay (ms)" },
  "src/prowler-scans/prowlerRegisterTransport.ts:1024": { count: 2, reason: "KiB byte-formatter display unit divisor" },
  "src/render-connection/rules.ts:128": { count: 1, reason: "Render provider owner/org identifier length cap" },
  "src/risk-register/RiskRegisterTable.tsx:120": { count: 1, reason: "table column min-width (px)" },
  "src/scoped-control-evidence/navigationState.ts:50": { count: 1, reason: "maxRestoreDepth client navigation restore cap" },
  "src/trust-center/admin/PublishedDocumentsSection.tsx:160": { count: 1, reason: "table column width (px)" },
  "src/ui/breakpoints.ts:1024": { count: 1, reason: "COMPACT_BREAKPOINT_PX layout breakpoint (px)" },
  "src/ui/marks/manifest.ts:32": { count: 4, reason: "SVG mark natural pixel dimensions" },
  "src/ui/marks/manifest.ts:2048": { count: 2, reason: "FedRAMP PNG mark natural width (px)" },
};

type RustConstAliasTarget = { relativePath: string; constName: string };

const RUST_DECIMAL_LITERAL = /^\d+(?:_\d+)*$/;

function stripRustCommentsAndStrings(source: string): string {
  const out: string[] = [];
  let i = 0;
  while (i < source.length) {
    const ch = source[i]!;
    const next = source[i + 1];

    if (ch === "/" && next === "/") {
      i += 2;
      while (i < source.length && source[i] !== "\n") i += 1;
      out.push(" ");
      continue;
    }

    if (ch === "/" && next === "*") {
      let depth = 1;
      i += 2;
      while (i < source.length && depth > 0) {
        if (source[i] === "/" && source[i + 1] === "*") {
          depth += 1;
          i += 2;
        } else if (source[i] === "*" && source[i + 1] === "/") {
          depth -= 1;
          i += 2;
        } else {
          if (source[i] === "\n") out.push("\n");
          i += 1;
        }
      }
      out.push(" ");
      continue;
    }

    const prev = i > 0 ? source[i - 1]! : "";
    if (!/[A-Za-z0-9_]/.test(prev)) {
      const prefixLen = ch === "r" ? 1 : (ch === "b" || ch === "c") && next === "r" ? 2 : 0;
      if (prefixLen > 0) {
        let j = i + prefixLen;
        while (source[j] === "#") j += 1;
        if (source[j] === '"') {
          const hashes = j - (i + prefixLen);
          i = j + 1;
          const closing = `"${"#".repeat(hashes)}`;
          const end = source.indexOf(closing, i);
          if (end === -1) {
            i = source.length;
          } else {
            for (let k = i; k < end; k += 1) {
              if (source[k] === "\n") out.push("\n");
            }
            i = end + closing.length;
          }
          out.push(" ");
          continue;
        }
      }
    }

    if (ch === '"') {
      i += 1;
      while (i < source.length) {
        const c = source[i]!;
        if (c === "\\") {
          i += 2;
          continue;
        }
        if (c === "\n") out.push("\n");
        i += 1;
        if (c === '"') break;
      }
      out.push(" ");
      continue;
    }

    if (ch === "'") {
      if (next === "\\") {
        i += 2;
        while (i < source.length && source[i] !== "'") {
          if (source[i] === "\\") i += 2;
          else i += 1;
        }
        if (source[i] === "'") i += 1;
        out.push(" ");
        continue;
      }
      if (next !== undefined && next !== "\n" && source[i + 2] === "'") {
        i += 3;
        out.push(" ");
        continue;
      }
    }

    out.push(ch);
    i += 1;
  }
  return out.join("");
}

function parseRustDecimal(token: string, rawExpr: string, context: string): number {
  if (!RUST_DECIMAL_LITERAL.test(token)) {
    throw new Error(`Unsupported usize expression "${rawExpr}" (factor "${token}") for ${context}`);
  }
  const value = Number(token.replaceAll("_", ""));
  if (!Number.isSafeInteger(value)) {
    throw new Error(`Unsafe integer in usize expression "${rawExpr}" for ${context}`);
  }
  return value;
}

function evaluateRustUsizeFactor(factor: string, rawExpr: string, context: string): number {
  const trimmed = factor.trim();
  const powMethodMatch = /^([^.\s]+)\.pow\(\s*([^)\s]+)\s*\)$/.exec(trimmed);
  if (powMethodMatch?.[1] && powMethodMatch[2]) {
    const base = parseRustDecimal(powMethodMatch[1], rawExpr, context);
    const exp = parseRustDecimal(powMethodMatch[2], rawExpr, context);
    const result = exp <= 53 ? base ** exp : Number.POSITIVE_INFINITY;
    if (!Number.isSafeInteger(result)) {
      throw new Error(`Unsafe integer in usize expression "${rawExpr}" for ${context}`);
    }
    return result;
  }
  const powParts = trimmed.split("**");
  if (powParts.length === 2) {
    const base = parseRustDecimal(powParts[0]!.trim(), rawExpr, context);
    const exp = parseRustDecimal(powParts[1]!.trim(), rawExpr, context);
    const result = exp <= 53 ? base ** exp : Number.POSITIVE_INFINITY;
    if (!Number.isSafeInteger(result)) {
      throw new Error(`Unsafe integer in usize expression "${rawExpr}" for ${context}`);
    }
    return result;
  }
  return parseRustDecimal(trimmed, rawExpr, context);
}

function evaluateRustUsizeExpr(rawExpr: string, context: string): number {
  const trimmed = rawExpr.trim();
  if (trimmed.length === 0) {
    throw new Error(`Empty usize expression for ${context}`);
  }
  let product = 1;
  for (const part of trimmed.split(/(?<!\*)\*(?!\*)/)) {
    const factor = evaluateRustUsizeFactor(part, trimmed, context);
    if (!Number.isSafeInteger(product * factor)) {
      throw new Error(`Unsafe integer in usize expression "${trimmed}" for ${context}`);
    }
    product *= factor;
  }
  return product;
}

function parseRustUsizeConstFromSource(
  source: string,
  relativePath: string,
  constName: string,
  aliases?: Readonly<Record<string, RustConstAliasTarget>>,
): number {
  const cleaned = stripRustCommentsAndStrings(source);
  const pattern = new RegExp(`\\bconst\\s+${constName}\\s*:\\s*usize\\s*=\\s*([^;]+);`, "g");
  const matches = [...cleaned.matchAll(pattern)];
  if (matches.length === 0) {
    throw new Error(`Could not locate \`const ${constName}: usize\` in ${relativePath}`);
  }
  if (matches.length > 1) {
    throw new Error(`Duplicate \`const ${constName}: usize\` definitions (${matches.length}) in ${relativePath}`);
  }
  const rawExpr = matches[0]?.[1]?.trim() ?? "";
  const aliasTarget = aliases?.[rawExpr];
  if (aliasTarget) {
    return parseRustUsizeConst(aliasTarget.relativePath, aliasTarget.constName);
  }
  return evaluateRustUsizeExpr(rawExpr, `${constName} in ${relativePath}`);
}

function parseRustUsizeConst(
  relativePath: string,
  constName: string,
  aliases?: Readonly<Record<string, RustConstAliasTarget>>,
): number {
  const source = readFileSync(join(repoRoot, relativePath), "utf8");
  return parseRustUsizeConstFromSource(source, relativePath, constName, aliases);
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
  test("each shared helper lives once in apps/web/src/shared/*", () => {
    const sourceFiles = getSourceFiles();
    assertScanCoverage(sourceFiles);
    const localBooleanHits = new Map<string, number>();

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
    const accessNames = new Set(["sameAccess", "sameMemberScope", "sessionScopeKey", "isOtherScope"]);
    const requestIdNames = new Set([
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
    ]);
    const apiErrorClassNames = new Set(["ApiError"]);
    const apiErrorHelperNames = new Set([
      "errorCodeFromPayload",
      "readErrorPayload",
      "readErrorCode",
      "readApiError",
      "readErrorReason",
      "isAuthError",
      "isAuthFailure",
      "isNotFoundError",
      "apiErrorCode",
    ]);
    const timeoutHelperNames = new Set(["withRequestTimeout"]);
    const timeoutConstNames = new Set([
      "SESSION_TIMEOUT_MS",
      "REMEDIATION_LOOKUP_TIMEOUT_MS",
      "REQUEST_TIMEOUT_MS",
      "EXTENDED_REQUEST_TIMEOUT_MS",
      "EXPORT_TIMEOUT_MS",
      "VERIFICATION_TIMEOUT_MS",
      "CONTROL_REQUEST_TIMEOUT_MS",
      "READ_TIMEOUT_MS",
      "PACKAGE_DOWNLOAD_TIMEOUT_MS",
    ]);

    expect(filesDefiningName(sourceFiles, decoderNamesAndAliases, localBooleanHits)).toEqual(["src/shared/decoders.ts"]);
    expect(filesDefiningName(sourceFiles, accessNames, localBooleanHits)).toEqual(["src/shared/access.ts"]);
    expect(filesDefiningName(sourceFiles, requestIdNames, localBooleanHits)).toEqual(["src/shared/requestId.ts"]);
    expect(filesDefiningName(sourceFiles, apiErrorClassNames, localBooleanHits)).toEqual(["src/shared/apiError.ts"]);
    expect(filesDefiningName(sourceFiles, apiErrorHelperNames, localBooleanHits)).toEqual(["src/shared/apiError.ts"]);

    // Only shared/timeouts.ts and remediation/transport.ts (RemediationTimeoutError wrapper) define withRequestTimeout.
    expect(filesDefiningName(sourceFiles, timeoutHelperNames, localBooleanHits)).toEqual([
      "src/remediation/transport.ts",
      "src/shared/timeouts.ts",
    ]);
    expect(filesDefiningName(sourceFiles, timeoutConstNames, localBooleanHits)).toEqual(["src/shared/timeouts.ts"]);

    // Every allowlisted non-exported local boolean variable must still exist once.
    const expectedBooleanCounts = Object.fromEntries(
      Object.keys(ALLOWED_LOCAL_GUARDED_BOOLEANS).map((key) => [key, 1]),
    );
    const actualBooleanCounts = Object.fromEntries(
      Object.keys(ALLOWED_LOCAL_GUARDED_BOOLEANS).map((key) => [key, localBooleanHits.get(key) ?? 0]),
    );
    expect(actualBooleanCounts).toEqual(expectedBooleanCounts);

    // Reject unallowlisted export aliases or re-exports of guarded names (and verify every allowlisted re-export is hit).
    const allGuardedNames = new Set<string>([
      ...decoderNamesAndAliases,
      ...accessNames,
      ...requestIdNames,
      ...apiErrorClassNames,
      ...apiErrorHelperNames,
      ...timeoutHelperNames,
      ...timeoutConstNames,
    ]);
    const { disallowed, reexportHits } = findDisallowedSharedExports(sourceFiles, allGuardedNames);
    expect(disallowed).toEqual([]);
    const expectedReexportCounts = Object.fromEntries(
      Object.keys(ALLOWED_SHARED_REEXPORTS).map((key) => [key, 1]),
    );
    const actualReexportCounts = Object.fromEntries(
      Object.keys(ALLOWED_SHARED_REEXPORTS).map((key) => [key, reexportHits.get(key) ?? 0]),
    );
    expect(actualReexportCounts).toEqual(expectedReexportCounts);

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
    expect(SHARED_LIMIT_VALUES.has(REGISTER_PAGE_SIZE)).toBe(true);
    expect(SHARED_LIMIT_VALUES.has(BODY_LIMIT_1K)).toBe(true);
    expect(SHARED_LIMIT_VALUES.has(TITLE_MAX)).toBe(true);

    const unexpectedLiteralLimits: string[] = [];
    const allowlistHits = new Map<string, number>();

    for (const file of outsideLimits) {
      walkNumericExpressions(file.ast, (expr, value) => {
        const jsxMaxLength = isJsxMaxLengthExpr(expr);
        if (!jsxMaxLength && !SHARED_LIMIT_VALUES.has(value)) return;
        const allowKey = `${file.rel}:${value}`;
        if (!jsxMaxLength && allowKey in ALLOWED_NON_LIMIT_NUMERALS) {
          allowlistHits.set(allowKey, (allowlistHits.get(allowKey) ?? 0) + 1);
          return;
        }
        unexpectedLiteralLimits.push(`${formatHit(file, expr)} [= ${value}]`);
      });
    }

    expect(unexpectedLiteralLimits).toEqual([]);
    const expectedAllowlistCounts = Object.fromEntries(
      Object.entries(ALLOWED_NON_LIMIT_NUMERALS).map(([key, entry]) => [key, entry.count]),
    );
    const actualAllowlistCounts = Object.fromEntries(
      Object.keys(ALLOWED_NON_LIMIT_NUMERALS).map((key) => [key, allowlistHits.get(key) ?? 0]),
    );
    expect(actualAllowlistCounts).toEqual(expectedAllowlistCounts);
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
    expect(() => evaluateRustUsizeExpr("_120", "test")).toThrow(/Unsupported usize expression/);
    expect(() => evaluateRustUsizeExpr("120_", "test")).toThrow(/Unsupported usize expression/);
    expect(() => evaluateRustUsizeExpr("1__000", "test")).toThrow(/Unsupported usize expression/);
    expect(() => evaluateRustUsizeExpr("crate::control_register::TITLE_MAX", "test")).toThrow(
      /Unsupported usize expression/,
    );
    expect(evaluateRustUsizeExpr("2 * 1024.pow(2)", "test")).toBe(2 * 1024 * 1024);
    expect(evaluateRustUsizeExpr("2 ** 18", "test")).toBe(256 * 1024);

    // Strip line/block comments and string literals, and reject duplicate definitions.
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
