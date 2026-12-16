import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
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
      highRisks: ratings.filter(({ likelihood, impact }) => (likelihood ?? 0) * (impact ?? 0) >= 15).length,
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

test("an operator rates a threat into the risk register, completes the version and starts the next one", async ({ page }) => {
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
  await page.route(/\/api\/program\/risks$/, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown> & { title: string; riskStatement: string };
    riskWrites.push(body);
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        risk: {
          id: "77", title: body.title, riskStatement: body.riskStatement, ownerMemberId: "priya", ownerActive: true,
          scopeEntries: [], likelihood: body.likelihood, impact: body.impact, treatment: body.treatment,
          createdAt: openedAt, createdByMemberId: "priya", revision: 1, revisedAt: openedAt, revisedByMemberId: "priya",
          owner: priya, createdBy: priya, revisedBy: priya,
        },
      },
    });
  });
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
  await drawer.getByRole("radio", { name: "Applies", exact: true }).check();
  await drawer.getByRole("button", { name: "Add to risk register" }).click();
  await expect(drawer).toBeHidden();

  // The catalogue's suggestion is the rating, and the risk is the catalogue's proposal, owned by the reader.
  expect(ratingWrites).toEqual([{ applicable: true, likelihood: 4, impact: 4, note: "" }]);
  expect(riskWrites).toHaveLength(1);
  expect(riskWrites[0]).toMatchObject({
    title: "Lost or stolen device exposes ePHI",
    ownerMemberId: "priya",
    likelihood: "high",
    impact: "high",
    treatment: { strategy: "mitigate", rationale: catalogue.threats[0]!.riskTemplate.treatment },
  });
  expect(linkWrites).toEqual([{ riskId: "77" }]);
  await threatRow.click();
  await expect(drawer.getByRole("link", { name: "Open the linked risk" })).toHaveAttribute("href", /77/);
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
  // The new version keeps the rating and its risk, and can be rated again.
  await threatRow.click();
  await expect(drawer.getByRole("link", { name: "Open the linked risk" })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Save rating" })).toBeVisible();
});
