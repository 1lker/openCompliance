#!/usr/bin/env node
// Refuses an SQL statement in the API that names a table with a `workspace_id` column and never
// mentions the workspace. In an installation with several companies such a statement can read or
// change another company's records.
//
//   node scripts/workspace-scope-check.mjs
//
// The checks workflow runs it. It reads every source file the server is built from: what only
// tests compile is told by its `#[cfg(test)]`, never by a file's name.
// scripts/workspace-scope-allowed.json lists the statements that may stay, by file and whole text,
// each with its reason. An entry nothing needs any more is refused, and so is one whose statement
// has changed.
//
// It is a net, not a proof. The workspace counts as mentioned wherever `workspace_id` or the table
// `workspaces` stands in the statement. So the check does not see:
// - a statement that only selects or returns `workspace_id`;
// - a wrong value bound to the condition;
// - a join, subquery or alternative that lacks the condition while another part has it;
// - every form of a statement put together at run time. It follows the constants, macros and
//   local variables that are plain text, and reads "{…} WHERE …" whatever its start names; a condition
//   chosen between texts, or added with `push_str`, it judges by the parts it can read.
// The test `every_example_role_starts_with_assigned_content_and_no_other_workspace_reads_it` reads
// the example's records from a second workspace and covers part of that.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { basename, dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const ALLOWED = "scripts/workspace-scope-allowed.json";
/** A comment, a character, or a string literal in its raw and plain forms. */
const RUST_TOKEN = /\/\/[^\n]*|\/\*[\s\S]*?\*\/|'(?:\\.|[^\\'])'|r(#+)"([\s\S]*?)"\1|r"([^"]*)"|"((?:\\[\s\S]|[^"\\])*)"/g;
const CFG = /#\[cfg\((.*?)\)\]/g;
/** Conditions that hold only in a test build. `any(target_os = "linux", test)` is not one. */
const TEST_ONLY = /^(?:test|feature = "test-support"|any\(test, feature = "test-support"\)|all\((?!.*not\().*\btest\b.*\))$/;
const TEST_MODULE_FILE = /^(?:\s|#\[[^\]]*\])*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;/;
/** The file a module names for itself: `#[path = "tests.rs"]`. */
const MODULE_PATH = /#\[path = "([^"]+)"\]/;
const INLINE_MODULE = /\bmod\s+(\w+)\s*\{/g;
const NAME = /(?:"?public"?\s*\.\s*)?"?([a-z_][a-z_0-9]*)"?/.source;
/** The tables after a keyword, also a list: `FROM a, b other`. */
const NAMED_TABLES = new RegExp(`\\b(?:FROM|JOIN|UPDATE|INTO|USING)\\s+(?:ONLY\\s+)?(${NAME}(?:(?:\\s+(?:AS\\s+)?\\w+)?\\s*,\\s*${NAME})*)`, "gi");
const LISTED_TABLE = new RegExp(`(?:^|,)\\s*${NAME}`, "gi");
const SQL_COMMENT = /--[^\n]*|\/\*[\s\S]*?\*\//g;
const WORKSPACE = /\bworkspace_id\b|\bworkspaces\b/i;
/** The constant, macro without arguments or local variable whose text starts here. */
const VALUE_NAME = /(?:const (\w+): &(?:'static )?str =|macro_rules! (\w+) \{\s*\(\) => \{|let (\w+) =)\s*(?:format!\(\s*)?$/;
/**
 * The shared start of a statement: `{REVIEW_FIELDS} WHERE …`, `{} WHERE …`. A workspace named in
 * there belongs to its joins, so the condition has to stand in the rest.
 */
const SHARED_START = /^\s*\{\w*\}(?=\s+WHERE\b)/;
/** How far before its text a name is looked for. */
const NAME_REACH = 160;
/** How many names deep a text is followed. */
const MAX_DEPTH = 4;

function* files(dir, suffix) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) yield* files(path, suffix);
    else if (entry.name.endsWith(suffix)) yield path;
  }
}

/** The tables and views whose rows belong to a workspace, from the migrations in order. */
function workspaceTables() {
  const tables = new Set();
  for (const path of [...files(join(root, "apps/api/migrations"), ".sql")].sort()) {
    const sql = readFileSync(path, "utf8").replace(SQL_COMMENT, "");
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

const blank = (text) => text.replace(/[^\n]/g, " ");

/** Where the item after an attribute ends: its closing bracket, `;` or `,`. */
function itemEnd(code, start) {
  let depth = 0;
  for (let index = start; index < code.length; index += 1) {
    const mark = code[index];
    if ("([{".includes(mark)) depth += 1;
    else if (")]}".includes(mark)) {
      depth -= 1;
      if (depth < 0) return index;
      if (depth === 0 && mark === "}") return index + 1;
    } else if (depth === 0 && (mark === ";" || mark === ",")) return index + 1;
  }
  return code.length;
}

/** The modules written out around a place in a source, from the outside in. */
const enclosing = (code, place) => [...code.matchAll(INLINE_MODULE)]
  .filter((module) => module.index < place && itemEnd(code, module.index) > place)
  .map((module) => module[1]);

/**
 * The source without the items only tests compile, and where the files of the modules among those
 * are: beside the source, or below the folder its own modules are in.
 */
function shipped(source) {
  const code = source.replace(RUST_TOKEN, blank);
  const modules = [];
  let kept = source;
  for (const attribute of source.matchAll(CFG)) {
    if (code[attribute.index] !== "#" || !TEST_ONLY.test(attribute[1])) continue;
    const start = attribute.index + attribute[0].length;
    const module = TEST_MODULE_FILE.exec(code.slice(start));
    if (module) {
      const inside = enclosing(code, attribute.index);
      const given = MODULE_PATH.exec(source.slice(start, start + module[0].length))?.[1].replace(/\.rs$/, "");
      modules.push(given && inside.length === 0 ? { beside: given } : { below: join(...inside, given ?? module[1]) });
    }
    const end = itemEnd(code, start);
    kept = kept.slice(0, start) + blank(kept.slice(start, end)) + kept.slice(end);
  }
  return { kept, modules };
}

/** Every source file under `src`, without those only tests compile. */
function shippedSources() {
  const sources = new Map();
  const testOnly = [];
  for (const path of files(join(root, "apps/api"), ".rs")) {
    if (!path.replaceAll("\\", "/").includes("/src/")) continue;
    const { kept, modules } = shipped(readFileSync(path, "utf8"));
    sources.set(path, kept);
    const stem = basename(path, ".rs");
    const home = ["lib", "main", "mod"].includes(stem) ? dirname(path) : join(dirname(path), stem);
    for (const { beside, below } of modules) testOnly.push(beside ? join(dirname(path), beside) : join(home, below));
  }
  for (const module of testOnly) {
    if (!sources.has(`${module}.rs`) && !existsSync(join(module, "mod.rs"))) {
      throw new Error(`no file for the test module ${relative(root, module)}`);
    }
    for (const path of sources.keys()) {
      if (path === `${module}.rs` || path.startsWith(join(module, "/"))) sources.delete(path);
    }
  }
  return sources;
}

/** The string literals of a source; those joined by one `concat!` count as one text, a macro in it as `{its_name}`. */
function* texts(source) {
  let end = 0;
  let depth = 0;
  /** The `concat!` being read: its text so far, where it starts and the depth it closes at. */
  let joined = null;
  for (const token of [...source.matchAll(RUST_TOKEN), null]) {
    const between = source.slice(end, token?.index);
    for (const mark of between.matchAll(/\bconcat!\s*\(|\b(\w+)!\s*\(|[()]/g)) {
      if (mark[0] === ")") {
        depth -= 1;
        if (joined && depth === joined.depth) {
          yield joined;
          joined = null;
        }
      } else {
        if (joined && mark[1]) joined.text += ` {${mark[1]}} `;
        else if (mark[0].startsWith("concat!") && !joined) joined = { index: end + mark.index, text: "", depth };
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
/** The texts a name stands for, by where it is known: its file, and for a constant or macro its crate and everywhere. */
const values = new Map();
for (const [path, source] of shippedSources()) {
  const file = relative(root, path).replaceAll("\\", "/");
  for (const { index, text: literal } of texts(source)) {
    const text = literal.replace(SQL_COMMENT, " ").replace(/\\"/g, '"');
    const named = VALUE_NAME.exec(source.slice(Math.max(0, index - NAME_REACH), index));
    if (named) {
      const shared = named[1] ?? named[2];
      const scopes = shared ? [file, crateOf(file), ""] : [file];
      for (const scope of scopes) {
        const key = `${scope}:${shared ?? named[3]}`;
        values.set(key, [...(values.get(key) ?? []), text]);
      }
    }
    literals.push({ file, source, index, text });
  }
}

/** The texts each `{name}` in a text can stand for, nearest scope first; none for a name not known. */
const inserted = (file, text) => [...text.matchAll(/\{(\w+)\}/g)].map(([, name]) =>
  values.get(`${file}:${name}`) ?? values.get(`${crateOf(file)}:${name}`) ?? values.get(`:${name}`) ?? []);

/** Whether a text names the workspace itself or through every text one of its `{names}` stands for. */
const mentionsWorkspace = (file, text, depth = 0) => WORKSPACE.test(text) || (depth < MAX_DEPTH
  && inserted(file, text).some((known) => known.length > 0
    && known.every((value) => mentionsWorkspace(file, value, depth + 1))));

/** The workspace's tables a text names, itself or through a text one of its `{names}` stands for. */
const namedTables = (file, text, depth = 0) => [
  ...[...text.matchAll(NAMED_TABLES)]
    .flatMap((match) => [...match[1].matchAll(LISTED_TABLE)].map((listed) => listed[1].toLowerCase()))
    .filter((name) => tables.has(name)),
  ...(depth < MAX_DEPTH
    ? inserted(file, text).flat().flatMap((value) => namedTables(file, value, depth + 1))
    : []),
];

const allowed = JSON.parse(readFileSync(join(root, ALLOWED), "utf8"));
const used = new Set();
const failures = [];
let statements = 0;
for (const { file, source, index, text } of literals) {
  const named = namedTables(file, text);
  if (named.length === 0 && !SHARED_START.test(text)) continue;
  statements += 1;
  if (mentionsWorkspace(file, text.replace(SHARED_START, ""))) continue;
  const words = text.replace(/\\\n/g, " ").replace(/\s+/g, " ").trim();
  const entry = allowed.statements.find((item) => item.file === file && item.statement === words);
  if (entry) {
    used.add(entry);
    continue;
  }
  const line = source.slice(0, index).split("\n").length;
  failures.push(`${file}:${line}: names ${[...new Set(named)].join(", ") || "a table through its shared start"} without a workspace: ${words}`);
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
