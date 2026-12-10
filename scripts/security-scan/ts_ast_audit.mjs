#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const [, , webDir, outPath] = process.argv;
if (!webDir || !outPath) {
  console.error("Usage: ts_ast_audit.mjs <web-dir> <out.json>");
  process.exit(2);
}

const require = createRequire(import.meta.url);
const ts = require(path.join(path.resolve(webDir), "node_modules", "typescript"));

const resolvedWebDir = path.resolve(webDir);
const srcRoot = path.join(resolvedWebDir, "src");
const generatedDir = path.join(srcRoot, "generated");
const files = [];

function walk(dir) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (full === generatedDir) continue;
    if (ent.isDirectory()) walk(full);
    else if (/\.(ts|tsx)$/.test(ent.name)) files.push(full);
  }
}
walk(srcRoot);

const stats = {
  files_scanned: files.length,
  any_keyword: [],
  as_any: [],
  double_cast: [],
  risky_as_cast: [],
  non_null_assertions: 0,
  dangerously_set_inner_html: [],
  inner_html: [],
  document_write: [],
  eval_or_function: [],
  window_open: [],
  javascript_url: [],
  post_message: [],
  web_storage: [],
};

const RISKY_PAT = /\b(json|parse|payload|raw|body|data|response|unknown|Record)\b/i;

for (const file of files) {
  const rel = path.relative(resolvedWebDir, file);
  const text = fs.readFileSync(file, "utf8");
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
  function loc(node) {
    const p = sf.getLineAndCharacterOfPosition(node.getStart(sf));
    return `${rel}:${p.line + 1}`;
  }
  function visit(node) {
    if (node.kind === ts.SyntaxKind.AnyKeyword) {
      stats.any_keyword.push(loc(node));
    } else if (ts.isAsExpression(node)) {
      const targetTxt = node.type.getText(sf);
      if (targetTxt === "any") {
        stats.as_any.push(loc(node));
      } else if (ts.isAsExpression(node.expression) && node.expression.type.getText(sf) === "unknown") {
        stats.double_cast.push(loc(node));
      } else if (targetTxt !== "const" && RISKY_PAT.test(node.expression.getText(sf))) {
        stats.risky_as_cast.push(loc(node));
      }
    } else if (ts.isNonNullExpression(node)) {
      stats.non_null_assertions += 1;
    } else if (ts.isJsxAttribute(node) && node.name.getText(sf) === "dangerouslySetInnerHTML") {
      stats.dangerously_set_inner_html.push(loc(node));
    } else if (ts.isPropertyAccessExpression(node)) {
      const prop = node.name.getText(sf);
      const expr = node.expression.getText(sf);
      if (prop === "innerHTML" || prop === "outerHTML") stats.inner_html.push(loc(node));
      else if (prop === "write" && expr.endsWith("document")) stats.document_write.push(loc(node));
      else if (prop === "open" && expr === "window") stats.window_open.push(loc(node));
      else if (prop === "postMessage") stats.post_message.push(loc(node));
      else if (
        expr === "localStorage" ||
        expr === "sessionStorage" ||
        expr === "window.localStorage" ||
        expr === "window.sessionStorage"
      ) {
        stats.web_storage.push(`${loc(node)} (${expr}.${prop})`);
      }
    } else if (ts.isCallExpression(node)) {
      const callee = node.expression.getText(sf);
      if (callee === "eval" || callee === "Function") stats.eval_or_function.push(loc(node));
    } else if (ts.isNewExpression(node) && node.expression.getText(sf) === "Function") {
      stats.eval_or_function.push(loc(node));
    } else if (ts.isStringLiteral(node) && /^javascript:/i.test(node.text.trim())) {
      stats.javascript_url.push(loc(node));
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);
}

fs.writeFileSync(
  outPath,
  JSON.stringify(
    {
      files_scanned: stats.files_scanned,
      counts: {
        any_keyword: stats.any_keyword.length,
        as_any: stats.as_any.length,
        double_cast: stats.double_cast.length,
        risky_as_cast: stats.risky_as_cast.length,
        non_null_assertions: stats.non_null_assertions,
        dangerously_set_inner_html: stats.dangerously_set_inner_html.length,
        inner_html: stats.inner_html.length,
        document_write: stats.document_write.length,
        eval_or_function: stats.eval_or_function.length,
        window_open: stats.window_open.length,
        javascript_url: stats.javascript_url.length,
        post_message: stats.post_message.length,
        web_storage: stats.web_storage.length,
      },
      findings: stats,
    },
    null,
    2,
  ),
);
