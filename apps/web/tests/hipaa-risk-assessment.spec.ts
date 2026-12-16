import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { Assessment, Catalogue, ThreatRating, VersionSummary } from "../src/hipaa-risk-assessment/transport";
import { person } from "./support/people";

const operator = { workspaceId: "northwind", memberId: "priya", role: "operator" } satisfies WorkspaceAccess;
const priya = person("priya", "Priya Shah");
const openedAt = "2026-12-01T09:00:00Z";
const laptopPath = /\/api\/hipaa-sra\/assessments\/7\/threats\/lost-or-stolen-laptop$/;

const catalogue: Catalogue = {
  safeguards: [{
    id: "164.308(a)(1)(ii)(A)",
    family: "administrative",
    standard: "Security management process",
    specification: "Risk analysis",
    required: true,
    summary: "Find and assess the likely threats and weaknesses that could expose ePHI.",
  }],
  threats: [{
    key: "lost-or-stolen-laptop",
    title: "Lost or stolen laptop",
    description: "A company laptop with cached ePHI is lost or taken, so a stranger may read it.",
    source: "human-unintentional",
    safeguards: ["164.308(a)(1)(ii)(A)"],
    suggestedLikelihood: 4,
    suggestedImpact: 4,
    riskTemplate: {
      title: "Lost or stolen device exposes ePHI",
      treatment: "Enforce full-disk encryption, screen lock and remote wipe on every device.",
    },
  }],
};

/** The assessment the server keeps for this test: its versions oldest first, and the ratings of the newest. */
function assessmentServer() {
  const versions: VersionSummary[] = [version(1)];
  let ratings: ThreatRating[] = [];

  function version(number: number): VersionSummary {
    return {
      version: number, state: "open", openedAt, openedBy: priya, completedAt: null, completedBy: null,
      safeguardsAnswered: 0, safeguardsTotal: 1, threatsTotal: 1, threatsRated: 0, threatsApplicable: 0, highRisks: 0, linkedRisks: 0,
    };
  }

  function counted(summary: VersionSummary): VersionSummary {
    return {
      ...summary,
      threatsRated: ratings.length,
      threatsApplicable: ratings.filter(({ applicable }) => applicable).length,
      // The register's band: high when the likelihood or the impact is 4 or 5.
      highRisks: ratings.filter(({ applicable, likelihood, impact }) => applicable && Math.max(likelihood ?? 0, impact ?? 0) >= 4).length,
      linkedRisks: ratings.filter(({ riskId }) => riskId !== null).length,
    };
  }

  return {
    read(): Assessment {
      const all = versions.map(counted).reverse();
      return {
        id: "7", title: "2026 risk analysis", createdAt: openedAt, createdBy: priya,
        versions: all, version: all[0]!, safeguards: [], threats: ratings,
      };
    },
    rate(rating: Omit<ThreatRating, "riskId" | "ratedAt" | "ratedBy" | "threatKey">): ThreatRating {
      const kept = ratings.find(({ threatKey }) => threatKey === "lost-or-stolen-laptop");
      const saved: ThreatRating = {
        threatKey: "lost-or-stolen-laptop", ...rating, riskId: kept?.riskId ?? null, ratedAt: openedAt, ratedBy: priya,
      };
      ratings = [saved];
      return saved;
    },
    link(riskId: string): ThreatRating {
      ratings = ratings.map((rating) => ({ ...rating, riskId }));
      return ratings[0]!;
    },
    complete() {
      const newest = versions.length - 1;
      versions[newest] = { ...versions[newest]!, state: "completed", completedAt: "2026-12-10T09:00:00Z", completedBy: priya };
    },
    start() {
      versions.push(version(versions.length + 1));
    },
  };
}

async function routeWorkspace(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/hipaa-sra\/catalogue$/, (route) => route.fulfill({ json: catalogue }));
}

test("an operator rates a threat into the risk register, completes the version and starts the next one", { tag: "@narrow" }, async ({ page }) => {
  await routeWorkspace(page);
  const server = assessmentServer();
  const ratingWrites: unknown[] = [];
  const riskWrites: Record<string, unknown>[] = [];
  const linkWrites: unknown[] = [];
  const startWrites: Record<string, unknown>[] = [];
  await page.route(/\/api\/hipaa-sra\/assessments\/7$/, (route) => route.fulfill({ json: server.read() }));
  await page.route(laptopPath, (route) => {
    const body = route.request().postDataJSON() as Parameters<typeof server.rate>[0];
    ratingWrites.push(body);
    return route.fulfill({ json: server.rate(body) });
  });
  let risk: Record<string, unknown> | undefined;
  await page.route(/\/api\/program\/risks$/, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown> & { title: string; riskStatement: string };
    riskWrites.push(body);
    risk = {
      id: "77", title: body.title, riskStatement: body.riskStatement, ownerMemberId: "priya", ownerActive: true,
      scopeEntries: [], likelihood: body.likelihood, impact: body.impact,
      likelihoodScore: body.likelihoodScore, impactScore: body.impactScore, treatment: body.treatment,
      createdAt: openedAt, createdByMemberId: "priya", revision: 1, revisedAt: openedAt, revisedByMemberId: "priya",
      owner: priya, createdBy: priya, revisedBy: priya,
    };
    return route.fulfill({ status: 201, json: { access: operator, risk } });
  });
  await page.route(/\/api\/program\/risks\/77$/, (route) => risk
    ? route.fulfill({ json: { access: operator, risk } })
    : route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route(/\/api\/hipaa-sra\/assessments\/7\/threats\/lost-or-stolen-laptop\/risk$/, (route) => {
    const body = route.request().postDataJSON() as { riskId: string };
    linkWrites.push(body);
    return route.fulfill({ json: server.link(body.riskId) });
  });
  await page.route(/\/api\/hipaa-sra\/assessments\/7\/complete$/, (route) => {
    server.complete();
    return route.fulfill({ json: server.read() });
  });
  await page.route(/\/api\/hipaa-sra\/assessments\/7\/versions$/, (route) => {
    startWrites.push(route.request().postDataJSON() as Record<string, unknown>);
    server.start();
    return route.fulfill({ status: 201, json: server.read() });
  });

  await page.goto("/frameworks/hipaa/risk-assessment/7?tab=threats");
  const threatRow = page.getByRole("link", { name: "Lost or stolen laptop", exact: true });
  const drawer = page.getByRole("dialog", { name: "Lost or stolen laptop" });
  await threatRow.click();
  // A threat applies until the reader says it does not. The catalogue only suggests a likelihood and an impact: nothing
  // is saved until the reader picks both.
  await expect(drawer.getByRole("checkbox", { name: "Does not apply" })).not.toBeChecked();
  const likelihood = drawer.getByRole("combobox", { name: /^Likelihood/ });
  const impact = drawer.getByRole("combobox", { name: /^Impact/ });
  await expect(likelihood).toHaveAccessibleDescription(/Suggested: Likely/);
  await expect(impact).toHaveAccessibleDescription(/Suggested: Major/);
  const saveRating = drawer.getByRole("button", { name: "Save rating" });
  const saveToRegister = drawer.getByRole("button", { name: "Save to risk register" });
  await expect(saveRating).toBeDisabled();
  await expect(saveToRegister).toBeDisabled();
  await likelihood.click();
  await page.getByRole("option", { name: "Likely", exact: true }).click();
  await expect(saveToRegister).toBeDisabled();
  await impact.click();
  await page.getByRole("option", { name: "Minor", exact: true }).click();
  await saveToRegister.click();
  await expect(drawer).toBeHidden();

  // The picked rating is saved, and the risk is the catalogue's proposal at those scores, owned by the reader.
  expect(ratingWrites).toEqual([{ applicable: true, likelihood: 4, impact: 2, note: "" }]);
  expect(riskWrites).toHaveLength(1);
  expect(riskWrites[0]).toMatchObject({
    title: "Lost or stolen device exposes ePHI",
    ownerMemberId: "priya",
    likelihood: "high",
    impact: "low",
    likelihoodScore: 4,
    impactScore: 2,
    treatment: { strategy: "mitigate", rationale: catalogue.threats[0]!.riskTemplate.treatment },
  });
  expect(linkWrites).toEqual([{ riskId: "77" }]);
  await threatRow.click();
  await expect(drawer.getByRole("link", { name: "Lost or stolen device exposes ePHI" })).toHaveAttribute("href", /77/);
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(drawer).toBeHidden();

  await page.getByRole("button", { name: "Complete version" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Complete version" }).click();
  const startNext = page.getByRole("button", { name: "Start new version" });
  await expect(startNext).toBeVisible();

  // A completed version reads only.
  await threatRow.click();
  await expect(drawer).toBeVisible();
  await expect(page.getByRole("button", { name: "Save rating" })).toHaveCount(0);
  await drawer.getByRole("button", { name: "Close", exact: true }).click();
  await expect(drawer).toBeHidden();

  await startNext.click();
  await expect(page.getByRole("button", { name: "Complete version" })).toBeVisible();
  expect(startWrites).toEqual([{ requestId: expect.stringMatching(/^[a-z0-9_-]{1,64}$/) }]);
  // The new version keeps the rating and its risk, and can be rated again. Its fully rated source opens folded.
  await page.getByRole("button", { name: "1 threat", exact: true }).click();
  await threatRow.click();
  await expect(drawer.getByRole("link", { name: "Lost or stolen device exposes ePHI" })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Save rating" })).toBeVisible();
});

type PackSummary = components["schemas"]["PackSummary"];

const hipaaPack: PackSummary = {
  origin: "shipped", framework: "hipaa-security-rule", edition: "45cfr164c-2020", name: "HIPAA Security Rule",
  sourceNote: "Identifiers only.", licenceNote: "Titles are paraphrased.", requirementCount: 1, mappedRequirementCount: 0,
  active: true, activation: { active: true, recordedByMemberId: operator.memberId, recordedAt: openedAt }, recorded: null,
};

function openVersion(changes: Partial<VersionSummary> = {}): VersionSummary {
  return {
    version: 1, state: "open", openedAt, openedBy: priya, completedAt: null, completedBy: null,
    safeguardsAnswered: 0, safeguardsTotal: 1, threatsTotal: 1, threatsRated: 0, threatsApplicable: 0, highRisks: 0, linkedRisks: 0,
    ...changes,
  };
}

test("the assessments are a tab of the HIPAA Security Rule page, which their old address opens", async ({ page }) => {
  await routeWorkspace(page);
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [hipaaPack], nextBefore: null },
  }));
  const version = openVersion();
  await page.route(/\/api\/hipaa-sra\/assessments$/, (route) => route.fulfill({
    json: { assessments: [{ id: "7", title: "2026 risk analysis", createdAt: openedAt, createdBy: priya, currentVersion: version }] },
  }));
  await page.route(/\/api\/hipaa-sra\/assessments\/7$/, (route) => route.fulfill({
    json: {
      id: "7", title: "2026 risk analysis", createdAt: openedAt, createdBy: priya,
      versions: [version], version, safeguards: [], threats: [],
    } satisfies Assessment,
  }));

  await page.goto("/frameworks/hipaa/risk-assessment");
  await expect(page).toHaveURL(/\/frameworks\?/);
  const url = new URL(page.url());
  expect(url.searchParams.get("pack")).toBe("shipped/hipaa-security-rule/45cfr164c-2020");
  expect(url.searchParams.get("tab")).toBe("risk-assessment");

  const assessment = page.getByRole("link", { name: "2026 risk analysis", exact: true });
  await expect(assessment).toHaveAttribute("href", "/frameworks/hipaa/risk-assessment/7");
  await assessment.click();
  await expect(page.getByRole("heading", { level: 1, name: "2026 risk analysis" })).toBeVisible();

  // The way back is the tab the assessment came from.
  await page.getByRole("navigation", { name: "Assessment navigation" }).getByRole("link", { name: "Risk assessment" }).click();
  await expect(page).toHaveURL(/[?&]tab=risk-assessment/);
  await expect(assessment).toBeVisible();
});

test("the header figures open the rows they count, and the filters keep only the matching rows", async ({ page }) => {
  await routeWorkspace(page);
  const ransomware = { ...catalogue.threats[0]!, key: "ransomware", title: "Ransomware encrypts the EHR", source: "technical" as const };
  await page.route(/\/api\/hipaa-sra\/catalogue$/, (route) => route.fulfill({
    json: { ...catalogue, threats: [...catalogue.threats, ransomware] } satisfies Catalogue,
  }));
  const version = openVersion({ threatsTotal: 2, threatsRated: 1, threatsApplicable: 1, highRisks: 1 });
  // Likely and Minor: the register rates the risk high by its likelihood alone, so the threat is high here too.
  const laptopRating: ThreatRating = {
    threatKey: "lost-or-stolen-laptop", applicable: true, likelihood: 4, impact: 2, note: "", riskId: null, ratedAt: openedAt, ratedBy: priya,
  };
  await page.route(/\/api\/hipaa-sra\/assessments\/7$/, (route) => route.fulfill({
    json: {
      id: "7", title: "2026 risk analysis", createdAt: openedAt, createdBy: priya,
      versions: [version], version, safeguards: [], threats: [laptopRating],
    } satisfies Assessment,
  }));

  await page.goto("/frameworks/hipaa/risk-assessment/7");
  const laptop = page.getByRole("link", { name: "Lost or stolen laptop", exact: true });
  const ransomwareRow = page.getByRole("link", { name: "Ransomware encrypts the EHR", exact: true });

  // High risks opens the threats in the register's high band.
  await page.getByRole("link", { name: "1", exact: true }).click();
  await expect(page).toHaveURL(/[?&]rating=high/);
  await expect(laptop).toBeVisible();
  await expect(ransomwareRow).toHaveCount(0);

  await page.getByRole("combobox", { name: "Rating" }).click();
  await page.getByRole("option", { name: "Not rated" }).click();
  await expect(page).toHaveURL(/[?&]rating=unrated/);
  await expect(ransomwareRow).toBeVisible();
  await expect(laptop).toHaveCount(0);

  // Safeguards answered opens the safeguards nobody answered yet.
  await page.getByRole("link", { name: "0 of 1", exact: true }).click();
  await expect(page).toHaveURL(/[?&]answer=unanswered/);
  await expect(page.getByRole("link", { name: "Risk analysis", exact: true })).toBeVisible();
});
