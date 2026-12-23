#!/usr/bin/env node
// Refuses interface and export text that presents a verdict of compliance, certification or audit
// readiness. The audit opinion belongs to the independent auditor or certification body; Open
// Compliance shows evidence, health, coverage, results and reviewer dispositions as separate facts
// (DESIGN.md, "Page header and wording"; AGENTS.md).
//
//   node scripts/verdict-wording-check.mjs              check the repository
//   node scripts/verdict-wording-check.mjs --self-test  check the rules on synthetic lines
//
// `pnpm --dir apps/web lint` runs both, so the checks workflow runs them too.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

/** Interface text, the code that writes exports and trust pages, the README and the published docs. */
const SCANNED = [
  "apps/web/src",
  "apps/api/crates/audit/src/audit_engagement",
  "apps/api/crates/audit/src/handoff_package",
  "apps/api/crates/audit/src/applicability_statements",
  "apps/api/crates/audit/src/soc2_documents",
  "apps/api/crates/audit/src/soc2_documents.rs",
  "apps/api/crates/controls/src/document_files",
  "apps/api/crates/controls/src/document_files.rs",
  "apps/api/crates/controls/src/isms_registers",
  "apps/api/crates/core/src/trust_center_site.rs",
  "README.md",
  "docs",
  "website",
  "demo-content",
];
/** Directories that hold dependencies or build output, never written text. */
const SKIPPED_DIRECTORIES = new Set(["node_modules", "dist", "build", ".astro", ".next", ".docusaurus"]);
const SKIPPED = [/\/generated\//, /\/tests?\//, /(^|\/)tests?\.rs$/, /\.test\.tsx?$/, /\.spec\.tsx?$/];
const EXTENSIONS = /\.(tsx?|m?js|rs|mdx?|html|astro)$/;
const CATALOGUE = /^apps\/web\/src\/i18n\/.*\.json$/;
const DEMO_SOURCE = /^demo-content\/.*\.(?:md|csv|json|txt)$/;

/** Each rule names a verdict the product never gives. */
export const RULES = [
  {
    name: "Turkish compliance or certification verdict",
    pattern: /(?<!\p{L})(?:uyumlu|sertifikalı)(?:dur|dır|sunuz|sınız|yız|yuz)?(?!\p{L})/iu,
  },
  {
    name: "Turkish readiness or score verdict",
    pattern: /(?<!\p{L})(?:(?:denetime|sertifikasyona|belgelendirmeye)\s+hazır|(?:uyum|uygunluk|hazırlık)\s+(?:puanı|skoru))/iu,
  },
  { name: "audit readiness verdict", pattern: /\baudit[- ]ready\b|\bready for (?:the |an |your )?audit\b/i },
  { name: "certification readiness verdict", pattern: /\bcertification[- ]ready\b|\bready for certification\b/i },
  { name: "single compliance or readiness score", pattern: /\b(?:compliance|readiness|audit) score\b/i },
  { name: "percentage verdict", pattern: /\d+\s?%\s?(?:audit|compliant|compliance|certified|certification)\b/i },
  {
    name: "compliance or certification verdict",
    pattern: /\b(?:you(?:'re| are)|(?:the |this |your )?(?:workspace|organi[sz]ation|company|program(?:me)?) is)(?: now)?(?: fully)? (?:compliant|certified)\b/i,
  },
  { name: "audit outcome verdict", pattern: /\b(?:pass(?:ed)? (?:the |your )audit|passed audit|audit (?:was )?passed)\b/i },
  { name: "attestation for a record disposition", pattern: /\b(?:auditor|reviewer|independent) attestation\b/i },
];

/**
 * Lines a rule may match on purpose, as `path` plus a substring of the line. Keep each entry with
 * its reason; the disclaimer itself names no verdict, so it needs none.
 */
export const ALLOWED = [
  // { path: "apps/web/src/example.tsx", text: "\"audit-ready\" is a phrase this product never uses" },
  // The rule itself: these two lines name the words the product never uses.
  { path: "docs/design/reference/figures-and-words.md", text: "Never present a verdict of compliance or certification, and never the words" },
  { path: "docs/design/reference/figures-and-words.md", text: "run by `pnpm --dir apps/web lint`, refuses verdict wording" },
];

export function findings(path, text) {
  const found = [];
  text.split("\n").forEach((line, index) => {
    for (const rule of RULES) {
      if (!rule.pattern.test(line)) continue;
      if (ALLOWED.some((entry) => entry.path === path && line.includes(entry.text))) continue;
      found.push({ path, line: index + 1, rule: rule.name, text: line.trim() });
    }
  });
  return found;
}

function files(path) {
  const absolute = join(root, path);
  const stats = statSync(absolute, { throwIfNoEntry: false });
  if (!stats) return [];
  if (stats.isFile()) return [path];
  return readdirSync(absolute)
    .filter((name) => !SKIPPED_DIRECTORIES.has(name))
    .flatMap((name) => files(join(path, name)));
}

function selfTest() {
  const refused = [
    "<Text>Your workspace is audit-ready.</Text>",
    "label: `${percent}% audit ready`,",
    "\"Ready for certification\"",
    "title=\"Compliance score\"",
    "You are fully compliant with SOC 2.",
    "<Heading>Auditor attestation</Heading>",
    "The organisation is certified.",
    "Şirketiniz uyumlu.",
    "Sertifikalısınız.",
    "Denetime hazır",
    "Uygunluk puanı",
    "Uyum skoru",
  ];
  const accepted = [
    "The audit opinion or certification decision belongs to the independent auditor or certification body.",
    "77% · 24 of 31 requirements met",
    "Every Windows computer in scope is compliant with at least one selected policy.",
    "American Institute of Certified Public Accountants",
    "Bağlantınız hazır.",
    "Uyum süreçlerinizi otomatikleştirin.",
  ];
  const failures = [
    ...refused.filter((line) => findings("self-test", line).length === 0).map((line) => `not refused: ${line}`),
    ...accepted.filter((line) => findings("self-test", line).length > 0).map((line) => `refused: ${line}`),
  ];
  ALLOWED.push({ path: "allow-test", text: "audit-ready" });
  if (findings("allow-test", "\"audit-ready\" is allow-listed here").length > 0) failures.push("allow-list ignored");
  ALLOWED.pop();
  if (failures.length > 0) {
    console.error(`verdict-wording-check self-test failed:\n${failures.join("\n")}`);
    process.exit(1);
  }
}

selfTest();
if (process.argv.includes("--self-test")) {
  console.log("verdict-wording-check self-test passed");
  process.exit(0);
}

const all = SCANNED.flatMap(files)
  .map((path) => path.split(sep).join("/"))
  // Always scan default and namespaced catalogues, even under a locale such as "test".
  .filter((path) => CATALOGUE.test(path) || DEMO_SOURCE.test(path) || (EXTENSIONS.test(path) && !SKIPPED.some((pattern) => pattern.test(`/${path}`))))
  .flatMap((path) => findings(relative(root, join(root, path)).split(sep).join("/"), readFileSync(join(root, path), "utf8")));

if (all.length > 0) {
  console.error("Text that presents a compliance, certification or audit-readiness verdict:");
  for (const item of all) console.error(`  ${item.path}:${item.line} (${item.rule}): ${item.text}`);
  console.error("The audit opinion belongs to the independent auditor. See DESIGN.md, \"Page header and wording\".");
  process.exit(1);
}
