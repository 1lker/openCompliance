import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { UNAVAILABLE_DATE_TEXT } from "../src/ui/format";
import { scanAccessibility } from "./support/accessibility";
import { mockConnectorCoverage } from "./support/connectorCoverage";
import { mockReadiness } from "./support/readiness";

type Pack = components["schemas"]["PackSummary"];
type Gaps = components["schemas"]["GapView"];
type Requirement = components["schemas"]["Requirement"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const recordedAt = "2026-12-03T10:00:00Z";

function requirement(
  identifier: string,
  title: string,
  parent: string | null,
  state: Requirement["state"],
  details?: Requirement["details"],
): Requirement {
  return {
    identifier,
    title,
    parent,
    description: null,
    state,
    controls: [],
    notAdopted: [],
    policies: [],
    ...(details ? { details } : {}),
  };
}

function packView(
  framework: string,
  edition: string,
  name: string,
  requirements: Requirement[],
): Gaps {
  const mapped = requirements.filter((item) => item.state === "mapped").length;
  const noControl = requirements.filter((item) => item.state === "no_control").length;
  const pack: Pack = {
    origin: "shipped",
    framework,
    edition,
    name,
    sourceNote: "Official text.",
    licenceNote: "Public law text.",
    requirementCount: mapped + noControl,
    mappedRequirementCount: mapped,
    active: true,
    activation: { active: true, recordedByMemberId: operator.memberId, recordedAt },
    recorded: { recordedByMemberId: operator.memberId, recordedAt },
  };
  return {
    access: operator,
    pack,
    counts: { noControl, mapped },
    requirements,
    unmappedCitations: [],
  };
}

async function mockPackPage(page: Page, view: Gaps) {
  const { framework, edition } = view.pack;
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await mockReadiness(page, operator);
  await mockConnectorCoverage(page);
  await page.route(`**/api/framework-packs/shipped/${framework}/${edition}/requirements`, (route) =>
    route.fulfill({ json: view }),
  );
  await page.route(`**/api/framework-packs/shipped/${framework}/${edition}/requirements/*/control-tests`, (route) =>
    route.fulfill({ json: { access: operator, tests: [] } }),
  );
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [], nextBefore: null } }),
  );
}

test(
  "requirement detail renders all populated EU AI Act dates, amendment, role and risk class, hides unset fields, and stays accessible without overflow",
  { tag: "@narrow" },
  async ({ page }) => {
    const view = packView("eu-ai-act", "2024-1689-2026-07-27", "EU AI Act", [
      requirement("CH-1", "General provisions", null, "section"),
      requirement("ART-72(3)", "Post-market monitoring plan", "CH-1", "no_control", {
        appliesFrom: "2026-08-02",
        appliesFromAnnexI: "2028-08-02",
        effectiveMandatoryFrom: "2027-12-02",
        amendedBy: "32026R1744",
        role: "provider",
        riskClass: "high_risk",
      }),
      requirement("ART-4(1)", "AI literacy", "CH-1", "no_control", {
        appliesFrom: "2025-02-02",
        amendedBy: "32026R1744",
        amendedFrom: "2026-07-27",
        role: "provider,deployer",
        riskClass: "general",
      }),
      requirement("ART-NONE", "Undetailed obligation", "CH-1", "no_control"),
    ]);
    await mockPackPage(page, view);

    await page.goto("/frameworks?pack=shipped%2Feu-ai-act%2F2024-1689-2026-07-27");

    // ART-72(3): shows formatted dates via <time datetime=...>, amendment act, role, and risk class; omits unset fields.
    await page.getByRole("treeitem", { name: /^ART-72\(3\) / }).click();
    const art72Detail = page.getByRole("region", { name: /ART-72\(3\) Post-market monitoring plan/ });
    const art72Levels = art72Detail.getByLabel("Requirement levels");
    await expect(art72Levels).toBeVisible();
    for (const iso of ["2026-08-02", "2028-08-02", "2027-12-02"]) {
      await expect(art72Levels.locator(`time[datetime="${iso}"]`)).toBeVisible();
      await expect(art72Levels).not.toContainText(iso);
    }
    await expect(art72Levels).toContainText("32026R1744");
    await expect(art72Levels).toContainText("Provider");
    await expect(art72Levels).toContainText("High risk");
    for (const omitted of ["Entity scope", "Amended from", "Baselines", "Not set"]) {
      await expect(art72Levels).not.toContainText(omitted);
    }

    const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
    expect(scan.violations).toEqual([]);
    const { scrollWidth, clientWidth } = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    expect(scrollWidth).toBeLessThanOrEqual(clientWidth);

    // ART-4(1): shows applies-from, amended-by, amended-from, multi-role, and risk class; omits unset date/scope fields.
    await page.getByRole("treeitem", { name: /^ART-4\(1\) / }).click();
    const art4Detail = page.getByRole("region", { name: /ART-4\(1\) AI literacy/ });
    const art4Levels = art4Detail.getByLabel("Requirement levels");
    await expect(art4Levels).toBeVisible();
    for (const iso of ["2025-02-02", "2026-07-27"]) {
      await expect(art4Levels.locator(`time[datetime="${iso}"]`)).toBeVisible();
      await expect(art4Levels).not.toContainText(iso);
    }
    await expect(art4Levels).toContainText("32026R1744");
    await expect(art4Levels).toContainText("Provider, Deployer");
    await expect(art4Levels).toContainText("General");
    for (const omitted of ["Annex I applies from", "Mandatory from", "Entity scope", "Not set"]) {
      await expect(art4Levels).not.toContainText(omitted);
    }

    // ART-NONE: requirement with no populated details renders no Requirement levels section.
    await page.getByRole("treeitem", { name: /^ART-NONE / }).click();
    const noneDetail = page.getByRole("region", { name: /ART-NONE Undetailed obligation/ });
    await expect(noneDetail).toBeVisible();
    await expect(noneDetail.getByLabel("Requirement levels")).toHaveCount(0);
  },
);

test("requirement detail formats EU NIS2 entityScope acronyms, renders scope-only requirements, and hides malformed or blank values", async ({ page }) => {
  const view = packView("eu-nis2", "2022-2555-2024-2690", "EU NIS2", [
    requirement("CH-4", "Cybersecurity risk-management measures", null, "section"),
    requirement("ART-20", "Governance", "CH-4", "no_control", {
      appliesFrom: "2024-10-18",
      entityScope: "essential_and_important",
    }),
    requirement("ART-21-DNS", "DNS provider incident reporting", "CH-4", "no_control", {
      entityScope: "dns_service_providers",
    }),
    requirement("ART-26-NONEU", "Jurisdiction for non-EU digital entities", "CH-4", "no_control", {
      entityScope: "relevant_digital_entities_non_eu",
    }),
    requirement("ART-MSP", "Managed service provider incidents", "CH-4", "no_control", {
      entityScope: "msp_mssp",
    }),
    requirement("ART-MALFORMED", "Malformed metadata", "CH-4", "no_control", {
      appliesFrom: "not-a-date",
      appliesFromAnnexI: "2026-99-99",
      effectiveMandatoryFrom: "2026-02-30",
      amendedFrom: "   ",
      amendedBy: "   ",
      entityScope: "   ",
      role: null,
      riskClass: "",
    }),
  ]);
  await mockPackPage(page, view);

  await page.goto("/frameworks?pack=shipped%2Feu-nis2%2F2022-2555-2024-2690");

  await page.getByRole("treeitem", { name: /^ART-20 / }).click();
  const art20Levels = page.getByRole("region", { name: /ART-20 Governance/ }).getByLabel("Requirement levels");
  await expect(art20Levels).toBeVisible();
  await expect(art20Levels.locator('time[datetime="2024-10-18"]')).toBeVisible();
  await expect(art20Levels).not.toContainText("2024-10-18");
  await expect(art20Levels).toContainText("Essential and important");
  await expect(art20Levels).not.toContainText("Not set");

  await page.getByRole("treeitem", { name: /^ART-21-DNS / }).click();
  const dnsLevels = page.getByRole("region", { name: /ART-21-DNS DNS provider incident reporting/ }).getByLabel("Requirement levels");
  await expect(dnsLevels).toBeVisible();
  await expect(dnsLevels).toContainText("DNS service providers");
  await expect(dnsLevels).not.toContainText("Applies from");
  await expect(dnsLevels).not.toContainText("Not set");

  await page.getByRole("treeitem", { name: /^ART-26-NONEU / }).click();
  const nonEuLevels = page.getByRole("region", { name: /ART-26-NONEU Jurisdiction for non-EU digital entities/ }).getByLabel("Requirement levels");
  await expect(nonEuLevels).toBeVisible();
  await expect(nonEuLevels).toContainText("Relevant digital entities (non-EU)");

  await page.getByRole("treeitem", { name: /^ART-MSP / }).click();
  const mspLevels = page.getByRole("region", { name: /ART-MSP Managed service provider incidents/ }).getByLabel("Requirement levels");
  await expect(mspLevels).toBeVisible();
  await expect(mspLevels).toContainText("MSP and MSSP");

  await page.getByRole("treeitem", { name: /^ART-MALFORMED / }).click();
  const malformedDetail = page.getByRole("region", { name: /ART-MALFORMED Malformed metadata/ });
  await expect(malformedDetail).toBeVisible();
  await expect(malformedDetail.getByLabel("Requirement levels")).toHaveCount(0);
  await expect(malformedDetail).not.toContainText(UNAVAILABLE_DATE_TEXT);
  await expect(malformedDetail).not.toContainText("not-a-date");
  await expect(malformedDetail).not.toContainText("Not set");
});
