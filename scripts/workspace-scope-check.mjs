#!/usr/bin/env node
// Refuses an SQL statement in the API that names a table with a `workspace_id` column and never
// mentions the workspace. In an installation with several companies such a statement can read or
// change another company's records.
//
//   node scripts/workspace-scope-check.mjs
//
// The checks workflow runs it. scripts/workspace-scope-allowed.json lists the statements that may
// stay, by file and first words, each with its reason. An entry nothing needs any more is refused.
//
// It is a net, not a proof. It does not see a wrong workspace bound to the condition, a join with
// the condition on one side only, or a condition in another alternative of the statement. In a
// statement put together at run time it follows constants and local variables that are plain text,
// and wants an entry for anything else. The test
// `every_example_role_starts_with_assigned_content_and_no_other_workspace_reads_it` reads
// every record route from a second workspace and covers part of that.
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const ALLOWED = "scripts/workspace-scope-allowed.json";
const SKIPPED_DIRS = new Set(["node_modules", "target", "tests"]);
/** Files that only tests compile. */
const TEST_FILE = /(?:^|[/_])(?:tests?|test_support|scratch_database)\.rs$/;
const TEST_MODULE = /#\[cfg\((?:all\(|any\()?test\b[^\]]*\]\s*(?:pub(?:\([^)]*\))? )?mod \w+ \{/;
/** A comment, a character, or a string literal in its raw and plain forms. */
const RUST_TOKEN = /\/\/[^\n]*|\/\*[\s\S]*?\*\/|'(?:\\.|[^\\'])'|r(#+)"([\s\S]*?)"\1|r"([^"]*)"|"((?:\\[\s\S]|[^"\\])*)"/g;
const NAMED_TABLE = /\b(?:FROM|JOIN|UPDATE|INTO|USING)\s+(?:ONLY\s+)?([a-z_][a-z_0-9]*)/g;
const WORKSPACE = /workspace/i;
/** The constant or local variable whose text starts here. */
const VALUE_NAME = /(?:const (\w+): &(?:'static )?str|let (\w+)) =\s*(?:format!\(\s*)?$/;
/** How far before its text a name is looked for. */
const NAME_REACH = 160;
/** How many names deep a text is followed. */
const MAX_DEPTH = 4;

function* files(dir, suffix) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIPPED_DIRS.has(entry.name)) yield* files(path, suffix);
    } else if (entry.name.endsWith(suffix)) yield path;
  }
}

/** The tables and views whose rows belong to a workspace, from the migrations in order. */
function workspaceTables() {
  const tables = new Set();
  for (const path of [...files(join(root, "apps/api/migrations"), ".sql")].sort()) {
    const sql = readFileSync(path, "utf8").replace(/--[^\n]*/g, "");
    for (const statement of sql.split(";")) {
      const created = /CREATE (?:UNLOGGED )?(?:TABLE(?: IF NOT EXISTS)?|(?:OR REPLACE )?VIEW) (\w+)/i.exec(statement);
      if (created && /\bworkspace_id\b/.test(statement)) tables.add(created[1]);
      const altered = /ALTER TABLE (?:IF EXISTS )?(?:ONLY )?(\w+)/i.exec(statement);
      if (altered && /ADD (?:COLUMN )?workspace_id\b/i.test(statement)) tables.add(altered[1]);
      const renamed = /RENAME TO (\w+)/i.exec(statement);
      if (altered && renamed && tables.has(altered[1])) tables.add(renamed[1]);
    }
  }
  return tables;
}

/** The string literals of a source; those joined by one `concat!` count as one text. */
function* texts(source) {
  let end = 0;
  let depth = 0;
  /** The `concat!` being read: its text so far, where it starts and the depth it closes at. */
  let joined = null;
  for (const token of [...source.matchAll(RUST_TOKEN), null]) {
    const between = source.slice(end, token?.index);
    for (const mark of between.matchAll(/\bconcat!\s*\(|[()]/g)) {
      if (mark[0] === ")") {
        depth -= 1;
        if (joined && depth === joined.depth) {
          yield joined;
          joined = null;
        }
      } else {
        if (mark[0] !== "(" && !joined) joined = { index: end + mark.index, text: "", depth };
        depth += 1;
      }
    }
    if (!token) return;
    end = token.index + token[0].length;
    const text = token[2] ?? token[3] ?? token[4];
    if (!text) continue;
    if (joined) joined.text += ` ${text} `;
    else yield { index: token.index, text };
  }
}

const crateOf = (file) => file.split("/src/")[0];

const tables = workspaceTables();
const literals = [];
/** The texts a name stands for, by where it is known: its file, and for a constant its crate and everywhere. */
const values = new Map();
for (const path of files(join(root, "apps/api"), ".rs")) {
  const file = relative(root, path).replaceAll("\\", "/");
  if (TEST_FILE.test(file)) continue;
  let source = readFileSync(path, "utf8");
  const tests = source.search(TEST_MODULE);
  if (tests >= 0) source = source.slice(0, tests);
  for (const { index, text } of texts(source)) {
    const named = VALUE_NAME.exec(source.slice(Math.max(0, index - NAME_REACH), index));
    if (named) {
      const scopes = named[1] ? [file, crateOf(file), ""] : [file];
      for (const scope of scopes) {
        const key = `${scope}:${named[1] ?? named[2]}`;
        values.set(key, [...(values.get(key) ?? []), text]);
      }
    }
    literals.push({ file, line: source.slice(0, index).split("\n").length, text });
  }
}

/** Whether a text names the workspace itself or through every text one of its `{names}` stands for. */
const mentionsWorkspace = (file, text, depth = 0) => WORKSPACE.test(text) || (depth < MAX_DEPTH
  && [...text.matchAll(/\{(\w+)\}/g)].some(([, name]) => {
    const known = values.get(`${file}:${name}`) ?? values.get(`${crateOf(file)}:${name}`) ?? values.get(`:${name}`) ?? [];
    return known.length > 0 && known.every((value) => mentionsWorkspace(file, value, depth + 1));
  }));

const allowed = JSON.parse(readFileSync(join(root, ALLOWED), "utf8"));
const used = new Set();
const failures = [];
let statements = 0;
for (const { file, line, text } of literals) {
  const named = [...text.matchAll(NAMED_TABLE)].map((match) => match[1]).filter((name) => tables.has(name));
  if (named.length === 0) continue;
  statements += 1;
  if (mentionsWorkspace(file, text)) continue;
  const words = text.replace(/\\\n/g, " ").replace(/\s+/g, " ").trim();
  const entry = allowed.statements.find((item) => item.file === file && words.startsWith(item.statement));
  if (entry) used.add(entry);
  else failures.push(`${file}:${line}: names ${[...new Set(named)].join(", ")} without a workspace: ${words.slice(0, 100)}`);
}
for (const entry of allowed.statements) {
  if (!used.has(entry)) failures.push(`${ALLOWED}: nothing needs "${entry.statement}" in ${entry.file}, remove it`);
}
for (const { file, statement, reason } of allowed.statements) {
  if (!file || !statement || !reason?.trim()) failures.push(`${ALLOWED}: an entry lacks its file, statement or reason`);
}
if (failures.length > 0) {
  console.error(failures.join("\n"));
  console.error(`\nAdd the workspace condition, or an entry with its reason to ${ALLOWED}.`);
  process.exit(1);
}
console.log(`workspace scope: ${statements} statements on ${tables.size} tables, ${allowed.statements.length} allowed without a workspace`);
