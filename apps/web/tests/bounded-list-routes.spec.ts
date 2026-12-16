import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";

type Schema = { $ref?: string; type?: string; properties?: Record<string, Schema> };
type Operation = {
  parameters?: Array<{ in: string; name: string }>;
  responses?: Record<string, { content?: { "application/json"?: { schema?: Schema } } }>;
};
type OpenApi = {
  paths: Record<string, { get?: Operation }>;
  components: { schemas: Record<string, Schema> };
};

const webRoot = fileURLToPath(new URL("..", import.meta.url));
const openapi = JSON.parse(readFileSync(join(webRoot, "openapi.json"), "utf8")) as OpenApi;

/** A query parameter that names a page: a size or the cursor of the page before. */
const PAGING_PARAMETER = /^(limit|offset|before|after[A-Za-z]*)$/;

/** Collections that are bounded by what they describe, not by a page. */
const BOUNDED_BY_DEFINITION: Record<string, string> = {
  "/api/workspace/roles": "at most 50 roles and assigned role IDs, matrix options, and 30 operators per cursor page",
  "/api/assets/{id}": "an asset returns its 200 newest history entries",
  "/api/audit-engagements/{id}": "an engagement pins at most 50 selections, its scope entries included; a pinned policy lists only its revisions in force on the engagement's dates; each scope entry carries its 30 newest in-scope periods; its fieldwork changes are the engagement's own record, which the handoff carries in full",
  "/api/audit-engagements/{id}/continuity": "every GitHub repository selected during the engagement's period, which the auditor reads in full, and the other connectors from the fixed set the release supports",
  "/api/audit-engagements/{id}/export-preview": "returns fixed section, redaction, omission and blocking counts plus the engagement's restricted export classes from the fixed set of two classes",
  "/api/audit-engagements/{id}/iso-27001-soa": "the engagement's selected approved Statement of Applicability returns the fixed set of 93 ISO/IEC 27001:2022 Annex A control entries",
  "/api/checks/{id}/exceptions": "a check returns the newest page of the earlier exceptions of its rule and target; older ones page through /exceptions/earlier",
  "/api/connector-coverage": "the connectors and the tests of each are the fixed set the release ships; a framework appears once per active pack",
  "/api/connectors/google-cloud": "the projects are the configured ones or the organization's, which every run reads in full; each lists the fixed set of Google Cloud tests",
  "/api/connectors/inventory":"one entry per enabled connector, from the fixed set the release supports",
  "/api/controls/{id}/evidence-items/library-changes": "the evidence items the release ships for the control's one starter entry",
  "/api/connectors/google-workspace/status": "the scopes are the fixed read-only set the release asks for; the roster is the tenant's administrators, which every collection reads in full",
  "/api/connectors/slack": "the required and missing scopes are the fixed read-only set the release asks for, the granted scopes are the ones Slack lists for the connected token in one response, and the latest run holds one result per shipped Slack test",
  "/api/framework-packs/editor": "one choice per custom framework an operator imports or drafts by hand, with only the selected working copy returned in full",
  "/api/email-domains": "the organization's own sending domains, which an operator lists by hand; each carries the fixed set of the release's rules",
  "/api/people-joins": "the active HR roster sources and API training snapshots are bounded by the fixed set of HR and training providers the release supports",
  "/api/iso-27001/registers/suggestions": "a register's suggestions come from the fixed set of company profile answers and at most 200 approved or in-use vendors",
  "/api/iso-27001/registers/approvals": "one change per record of one register since its latest approval, which the approver reads in full before approving the register again",
  "/api/program/trainings": "the workspace's active trainings, newest first, at most 200",
  "/api/program/responsibilities": "the fixed set of five program responsibilities and their 500 newest changes",
  "/api/trainings/mine": "the trainings assigned to the signed-in member, at most 200",
  "/api/devices/mine": "the devices the connected device managers assign to the signed-in member's work email",
  "/api/ai-assistant": "the signed-in member's own AI assistant tokens, of which the list holds the 50 newest",
  "/api/connectors/{provider}/settings": "the fields are the fixed set of connection settings the release defines for the connector, and the unreadable keys are a subset of them",
  "/api/me/notifications/preferences": "one choice per kind of event the release defines that the member's role is asked about",
  "/api/notifications/defaults": "one workspace default per kind of event the release defines",
  "/api/audit-request-lists": "the fixed set of starter request lists the release ships, each with readiness counts",
  "/api/audit-engagements/{id}/requests": "an engagement holds at most 2,000 requests (MAX_REQUESTS), which the audit team works through as one list",
  "/api/starter-risks": "the risks and categories of the starter risk library the release ships",
  "/api/connectors/aws": "the tests are the shipped AWS set; the Regions are the ones the server's settings name or the account's enabled Regions, which every run reads in full, and the unread Regions are a subset of them",
  "/api/connectors/okta": "the scopes are the fixed read-only set the release asks for; the roster holds the operator's decisions for the org's administrators, and the latest run lists the administrators, which every run reads in full",
  "/api/connectors/rippling": "the scopes are the fixed read-only set the release asks for; the roster is the company's workers and the latest run lists its managed devices, both of which every run reads in full",
  "/api/connectors/rippling/joiners-and-leavers": "the joiners and leavers of a period are drawn from the latest roster, which every run reads in full",
  "/api/connectors/jumpcloud": "the scopes are the fixed read-only set the release asks for, and the latest run holds the five shipped JumpCloud tests and receipt inputs, which every run reads in full",
  "/api/connectors/supabase": "the permissions are the fixed read-only set the release asks for and the latest run holds one summary per shipped Supabase test",
  "/api/connectors/vercel": "the permissions are the fixed read-only set the release asks for and the latest run holds one summary per shipped Vercel test",
  "/api/connectors/cloudflare": "the permissions are the fixed read-only set the release asks for and the latest run holds one summary per shipped Cloudflare test",
  "/api/connectors/netlify": "the permissions are the fixed read-only set the release asks for and the latest run holds one summary per shipped Netlify test",
  "/api/connectors/heroku": "the scopes are the fixed read-only set the release asks for, and the latest run lists one summary per shipped Heroku test",
  "/api/connectors/render": "the scopes are the fixed read-only set the release asks for, and the latest run lists one summary per shipped Render test",
  "/api/connectors/digitalocean": "the scopes are the fixed read-only set the release asks for, and the latest run lists one summary per shipped DigitalOcean test",
  "/api/connectors/mongodb-atlas": "the permissions are the fixed read-only set the release asks for, and the latest run lists one summary per shipped MongoDB Atlas test",
  "/api/connectors/azure-devops": "the scopes, tests and not-covered items are the fixed set the release defines; the repositories are the organisation's discovered repositories read for selection",
  "/api/connectors/bitbucket": "the required scopes and not-covered items are fixed; the repositories, manual evidence and retrospective approvals belong to the connected workspace",
  "/api/connectors/gitlab": "the required scopes are the fixed read-only set the release asks for; the projects are the connected instance's discovered projects read for selection",
  "/api/connectors/azure": "the tests are the shipped Azure set; the subscriptions are the ones the server's settings name, which every run reads in full; results are the latest result of each test per configured subscription",
  "/api/connectors/entra": "the permissions are the fixed set the release reads with; the roster holds the operator's decisions for the tenant's administrators, and the latest run lists the evaluated accounts and other directory role holders, which every run reads in full",
  "/api/connectors/intune": "the tests and permissions are the fixed shipped Microsoft Intune set; the latest run lists the tenant's managed devices, which every run reads in full",
  "/api/connectors/jamf-pro": "the privileges are the fixed shipped Jamf Pro set; the latest run lists the server's managed Macs, which every run reads in full",
  "/api/connectors/kandji": "the permissions are the fixed shipped Kandji (Iru) set; the latest run lists the tenant's managed Macs, which every run reads in full",
  "/api/connectors/crowdstrike-falcon": "the scopes are the fixed shipped CrowdStrike Falcon set; the latest run lists the managed computers evaluated against the workspace's device roster and any unmatched Falcon hosts, which every run reads in full",
  "/api/connectors/microsoft-defender-endpoint": "the permissions are the fixed shipped Microsoft Defender for Endpoint set; the latest run lists the managed computers evaluated against the workspace's device roster and any unmatched Defender machines, which every run reads in full",
  "/api/connectors/datadog": "the permissions are the fixed shipped Datadog set; the latest run lists the connected site's log indexes, log archives and active detection rules, which every run reads in full",
  "/api/connectors/knowbe4": "the scopes are the fixed shipped KnowBe4 Reporting API read endpoints; the latest run lists active HR people evaluated for training completion and any unmatched HR people or KnowBe4 users, which every run reads in full",
  "/api/connectors/onepassword": "the scopes are the fixed shipped 1Password set; the latest run lists the workforce enrolment and leaver results and any unmatched 1Password accounts, which every run reads in full",
  "/api/connectors/pagerduty": "the scopes are the fixed shipped PagerDuty set; the latest run lists the account's services, lookback-window incidents, post-incident reviews and audit trail summary, which every run reads in full",
  "/api/connectors/bamboohr": "the scopes are the fixed documented BambooHR set; the roster and latest assessment hold the company's employees, which every run reads in full",
  "/api/connectors/bamboohr/joiners-and-leavers": "the joiners and leavers of a period are drawn from the latest BambooHR roster, which every run reads in full",
  "/api/connectors/deel": "the scopes are the fixed documented Deel Read-only preset set; the roster and latest assessment hold the organization's people, which every run reads in full",
  "/api/connectors/deel/joiners-and-leavers": "the joiners and leavers of a period are drawn from the latest Deel roster, which every run reads in full",
  "/api/connectors/jira": "the scopes are the fixed shipped Jira Cloud set; the latest run lists the sampled change and access tickets evaluated within the configured audit period, which every run reads in full",
  "/api/connectors/linear": "the scopes are the fixed shipped Linear set; the latest run lists the sampled change and access issues evaluated within the configured audit period, which every run reads in full",
  "/api/connectors/snyk": "the permissions and tests are the fixed shipped Snyk set; the latest run lists the accessible organizations, in-scope repositories, open critical/high findings and ignored triage trail evaluated in full",
  "/api/connectors/snowflake": "the permissions and tests are the fixed shipped Snowflake set; the latest run lists the evaluated Snowflake users and admin role holders",
  "/api/example/roster": "the bundled example workspace has a fixed roster",
  "/api/vendors/catalog": "the starter vendor catalog ships with the product and has a fixed size",
  "/api/vendors/{id}": "a vendor returns its 30 newest reviews and the first page of its revisions; older ones page through /revisions",
  "/api/vendors/{id}/public-signals": "a vendor lists at most five domains, each with its one latest read of a fixed set of signals",
  "/api/vendors/{id}/review-questions": "the review questionnaire ships with the product as a fixed set of at most 78 questions across 10 domains, filtered for the vendor's tier and conditions",
  "/api/overview": "recent checks are the latest five",
  "/api/program/scope/{id}": "an entry returns its 30 newest in-scope periods and its 30 newest first-day corrections",
  "/api/program/scope/{id}/open-work": "the server caps the open evidence requests it returns",
  "/api/session": "a member holds some of the four presets of the permission matrix, and each grants capabilities from its fixed four",
  "/api/remediations/due-dates": "one default due date per severity, from the fixed set of four",
  "/api/program/policies/templates": "the catalog ships with the product and has a fixed size",
  "/api/program/policies/{id}/timeline": "one policy's published revision history, read in full to compute effective and superseded periods",
  "/api/program/policies/{id}/revisions/{revision}/roster": "one policy revision's point-in-time acknowledgement roster as of a single UTC date, hashed and exported in full",
  "/api/starter-controls": "the library ships with the product and has a fixed size",
  "/api/test-catalog": "the shipped test catalog plus the distinct rule IDs in the workspace's records",
  "/api/workspace/setup-check": "the setup check runs a fixed set of probes",
  "/api/workspace/setup-checklist": "the stages and their steps are the fixed set the release defines; a framework step holds one count per active framework",
  "/api/my-work": "the kinds of work a member can be asked for are the fixed set the release defines; each group's items page through /api/my-work/{group}",
  "/api/trust-center": "the workspace's full Trust Center publication history and active in-use subprocessors, which operators read in full",
  "/api/public/trust-center/{slug}": "the workspace's full set of currently published Trust Center documents and active in-use subprocessors, which visitors read in full",
  "/api/prowler-imports/settings": "workspace Prowler import settings return the fixed list of verified Prowler releases supported by this build",
  "/api/prowler-imports/catalog": "the verified Prowler AWS check catalog and services list ship with the release and have a fixed size",
  "/api/prowler-imports/{id}": "one scan's expected-scope assessments are bounded by the checks, regions and services configured for that scan",
  "/api/iso-27001/readiness": "workspace ISO 27001 ISMS readiness summary across the fixed 7 Clauses 4–10, 93 Annex A controls, active Reduce-risk traceability, open gaps and engagement reviewer dispositions",
  "/api/retention/overview": "the workspace's retention schedule has one summary row per fixed evidence class (four classes)",
  "/api/retention/records/{evidence_class}/{record_id}/status": "active holders blocking one evidence record's deletion are bounded by that single record's pins, open engagements, publications and holds",
};

/** Lists that use fixed-size numbered pages and report a total or whether more rows remain. */
const PAGED_BY_NUMBER: Record<string, string> = {
  "/api/iso-27001/registers": "30 current records or revisions per zero-based page, with hasMore for the next page",
  "/api/program/devices": "50 devices a page, by person, then device name",
  "/api/program/people": "50 people a page, by name",
  "/api/program/people/org-chart": "50 active people a page, by manager and department",
  "/api/program/offboarding": "50 leavers a page, newest end date first; the systems are the workspace's own, which an operator lists by hand (at most 100 active), and the connectors are one per connected account whose leaver rule has run",
};

/** Lists of one record's own history that have no page yet; each is a follow-up, not a precedent. */
const UNPAGED_PER_RECORD: Record<string, string> = {
  "/api/checks/{id}/drafts": "every follow-up draft of one check; one is pending at a time",
  "/api/audit-engagements/{id}/populations": "the sampling populations an auditor generated for one engagement, each a frozen list",
};

const shape = (path: string) => path
  .replace(/\$\{[^}]*\}/g, "{}")
  .replace(/\{[^}]*\}/g, "{}")
  .replace(/([^/])\{\}$/, "$1");

function resolve(schema: Schema | undefined): Schema | undefined {
  return schema?.$ref ? openapi.components.schemas[schema.$ref.split("/").pop() ?? ""] : schema;
}

function sourceFiles(directory: string): string[] {
  return readdirSync(directory).flatMap((name) => {
    const path = join(directory, name);
    if (statSync(path).isDirectory()) return name === "generated" ? [] : sourceFiles(path);
    return /\.tsx?$/.test(name) ? [path] : [];
  });
}

/** Every `/api/...` path a web source file names, with parameters reduced to `{}`. */
function pathsCalledByWebCode(): Set<string> {
  const called = new Set<string>();
  for (const file of sourceFiles(join(webRoot, "src"))) {
    for (const match of readFileSync(file, "utf8").matchAll(/(["'`])(\/api\/[^"'`]*)\1/g)) {
      called.add(shape(match[2]!.split("?")[0]!));
    }
  }
  return called;
}

function listRoutes() {
  return Object.entries(openapi.paths).flatMap(([path, item]) => {
    const get = item.get;
    const properties = resolve(get?.responses?.["200"]?.content?.["application/json"]?.schema)?.properties ?? {};
    const isList = Object.values(properties).some((property) => resolve(property)?.type === "array");
    const query = (get?.parameters ?? []).filter((parameter) => parameter.in === "query").map(({ name }) => name);
    return get && isList ? [{ path, query }] : [];
  });
}

test("every list route the web app calls pages by a cursor or is bounded by definition", () => {
  const called = pathsCalledByWebCode();
  const calledLists = listRoutes().filter(({ path }) => called.has(shape(path)));
  expect(calledLists.length).toBeGreaterThan(0);

  const unbounded = calledLists
    .filter(({ path, query }) => !query.some((name) => PAGING_PARAMETER.test(name))
      && !(path in BOUNDED_BY_DEFINITION) && !(path in PAGED_BY_NUMBER) && !(path in UNPAGED_PER_RECORD))
    .map(({ path }) => path);
  expect(unbounded).toEqual([]);
});

test("the checks list is read only through the paged summaries route", () => {
  expect(openapi.paths["/api/checks"]).toBeUndefined();
  const summaries = listRoutes().find(({ path }) => path === "/api/check-summaries");
  expect(summaries?.query).toEqual(expect.arrayContaining(["limit", "afterCheckedAt", "afterId", "search"]));

  const called = pathsCalledByWebCode();
  expect(called.has("/api/check-summaries")).toBe(true);
  expect(called.has("/api/checks")).toBe(false);
});

test("the exceptions to paging name routes that exist and are still called", () => {
  const known = new Set(listRoutes().map(({ path }) => path));
  for (const path of [...Object.keys(BOUNDED_BY_DEFINITION), ...Object.keys(PAGED_BY_NUMBER), ...Object.keys(UNPAGED_PER_RECORD)]) {
    expect(known.has(path)).toBe(true);
  }
  for (const { path, query } of listRoutes().filter(({ path }) => path in PAGED_BY_NUMBER)) {
    expect(query, path).toContain("page");
  }
});
