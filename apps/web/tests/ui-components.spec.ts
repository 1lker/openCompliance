import { expect, test, type Page } from "@playwright/test";
import { scanAccessibility } from "./support/accessibility";

/**
 * The shared display components are tested through the gallery page, which only
 * the Vite dev server serves. Against the built application the page does not
 * exist and these tests skip.
 */
const GALLERY_PATH = "/ui-gallery.html";
const GALLERY_READY_MS = 10_000;
const DESKTOP_WIDTH = 1280;
const TABLET_WIDTH = 768;
const NARROWEST_WIDTH = 320;
const VIEWPORT_HEIGHT = 900;
const storageKey = "open-compliance.appearance";

const fingerprint = `sha256:4be1a07f6d9c2e51b83a0f4c7d29e6b1a5c38d70f4e92b6a1c05d83e7f2ac09a`;

async function openGallery(page: Page, mode: "light" | "dark" = "light") {
  await page.addInitScript(
    ({ key, appearance }) => {
      window.localStorage.setItem(key, JSON.stringify(appearance));
      const copied: string[] = [];
      (window as unknown as { __copied: string[] }).__copied = copied;
      Object.defineProperty(navigator, "clipboard", {
        configurable: true,
        value: {
          writeText: async (text: string) => {
            copied.push(text);
          },
        },
      });
    },
    { key: storageKey, appearance: { mode, accent: "monochrome" } },
  );
  await page.goto(GALLERY_PATH);
  const served = await page
    .locator("main.gallery")
    .waitFor({ timeout: GALLERY_READY_MS })
    .then(() => true, () => false);
  test.skip(!served, "The UI gallery is served by the Vite dev server only.");
}

async function copiedValues(page: Page) {
  return page.evaluate(() => (window as unknown as { __copied: string[] }).__copied);
}

test.describe("dates", () => {
  test.use({ timezoneId: "Pacific/Auckland" });

  test("read in UTC with the recorded value kept, whatever the viewer's time zone", async ({ page }) => {
    await openGallery(page);

    const date = page.getByTestId("date").locator("time");
    await expect(date).toHaveText("3 Dec 2026");
    await expect(date).toHaveAttribute("datetime", "2026-12-03T09:00:00Z");

    const dateTime = page.getByTestId("date-time").locator("time");
    await expect(dateTime).toHaveText("3 Dec 2026, 09:00 UTC");
    await expect(dateTime).toHaveAttribute("datetime", "2026-12-03T09:00:00.123456Z");

    const dayEnd = page.getByTestId("date-day-end").locator("time");
    await expect(dayEnd).toHaveText("3 Dec 2026, 23:59 UTC");
    await expect(dayEnd).toHaveAttribute("datetime", "2026-12-03T23:59:00Z");
  });

  test("a date field shows the same format as the rest of the product", async ({ page }) => {
    await openGallery(page);
    await expect(page.getByTestId("date-field").getByRole("combobox", { name: "Review date" })).toHaveValue(
      "3 Dec 2026",
    );
  });
});

test.describe("people", () => {
  test("show the display name and keep the ID out of the label", async ({ page }) => {
    await openGallery(page);

    const owner = page.getByTestId("person-owner");
    await expect(owner).toContainText("Priya Shah");
    await expect(owner).not.toContainText("mem_4k2p9");

    const withId = page.getByTestId("person-with-id");
    const name = withId.getByText("Daniel Okafor");
    const id = withId.getByText("mem_8d1x3");
    await expect(id).toBeVisible();
    await expect(withId.locator("code")).toHaveCount(0);
    const nameBox = await name.boundingBox();
    const idBox = await id.boundingBox();
    expect(nameBox && idBox && nameBox.y < idBox.y).toBe(true);
  });

  test("never fall back to the ID when no name is recorded", async ({ page }) => {
    await openGallery(page);

    const unnamed = page.getByTestId("person-unnamed");
    await expect(unnamed).not.toContainText("mem_9s4c1");
    expect(((await unnamed.innerText()) ?? "").trim().length).toBeGreaterThan(0);
  });

  test("mark someone who left, and an empty owner slot, with more than the name", async ({ page }) => {
    await openGallery(page);

    const inactive = page.getByTestId("person-inactive");
    await expect(inactive).toContainText("Maria Gonzalez");
    const supporting = (await inactive.innerText()).replace("Maria Gonzalez", "").trim();
    expect(supporting.length).toBeGreaterThan(0);

    const noOwner = page.getByTestId("person-no-owner");
    await expect(noOwner.locator("svg")).toHaveCount(1);
    expect(((await noOwner.innerText()) ?? "").trim().length).toBeGreaterThan(0);
    await expect(page.getByTestId("person-no-reviewer")).toContainText("No reviewer");
  });

  test.describe("at the narrowest width", () => {
    test.use({ viewport: { width: NARROWEST_WIDTH, height: VIEWPORT_HEIGHT } });

    test("a long name wraps instead of overflowing the page", async ({ page }) => {
      await openGallery(page);
      await expect(page.getByTestId("person-long-name")).toContainText("Featherstonehaugh");
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      expect(overflow).toBeLessThanOrEqual(0);
    });
  });
});

test.describe("identifiers", () => {
  test("keep both ends of a long value and copy the whole value", async ({ page }) => {
    await openGallery(page);

    const identifier = page.getByTestId("identifier-fingerprint");
    const shown = (await identifier.locator("code").innerText()).trim();
    expect(shown).toContain("…");
    expect(shown.length).toBeLessThan(fingerprint.length);
    const [head = "", tail = ""] = shown.split("…");
    expect(fingerprint.startsWith(head)).toBe(true);
    expect(fingerprint.endsWith(tail)).toBe(true);
    await expect(identifier).not.toContainText(fingerprint);

    await identifier.getByRole("button", { name: "Copy revision fingerprint" }).click();
    expect(await copiedValues(page)).toEqual([fingerprint]);
  });

  test("leave a short value whole, with a copy control that names what it copies", async ({ page }) => {
    await openGallery(page);

    const identifier = page.getByTestId("identifier-short");
    await expect(identifier.locator("code")).toHaveText("CC8.1");
    await identifier.getByRole("button", { name: "Copy requirement code" }).click();
    expect(await copiedValues(page)).toEqual(["CC8.1"]);
  });
});

test.describe("statuses", () => {
  const results = [
    { key: "passed", variant: "neutral" },
    { key: "failed", variant: "error" },
    { key: "insufficient_evidence", variant: "warning" },
    { key: "not_applicable", variant: "neutral" },
    { key: "not_run", variant: "neutral" },
  ];
  const lifecycles = [
    "draft",
    "proposed",
    "in_review",
    "approved",
    "in_force",
    "in_use",
    "superseded",
    "active",
    "ended",
    "revoked",
    "retired",
    "withdrawn",
  ];

  async function iconAndLabel(page: Page, testId: string) {
    const specimen = page.getByTestId(testId);
    await expect(specimen.locator("svg")).toHaveCount(1);
    return {
      icon: await specimen.locator("svg").innerHTML(),
      label: (await specimen.innerText()).replace(/^[^\n]*\n/, "").trim(),
    };
  }

  test("every check result is a badge with its own icon, label and tone", async ({ page }) => {
    await openGallery(page);

    const seen: { icon: string; label: string }[] = [];
    for (const { key, variant } of results) {
      const badge = page.getByTestId(`result-${key}`).locator("[data-variant]");
      await expect(badge).toHaveCount(1);
      await expect(badge).toHaveAttribute("data-variant", variant);
      seen.push(await iconAndLabel(page, `result-${key}`));
    }
    expect(seen.every(({ label }) => label.length > 0)).toBe(true);
    expect(new Set(seen.map(({ icon }) => icon)).size).toBe(results.length);
    expect(new Set(seen.map(({ label }) => label)).size).toBe(results.length);
  });

  test("lifecycle states are icon and text without a badge, and never reuse a result icon", async ({ page }) => {
    await openGallery(page);

    const resultIcons: string[] = [];
    for (const { key } of results) resultIcons.push((await iconAndLabel(page, `result-${key}`)).icon);

    const seen: { icon: string; label: string }[] = [];
    for (const key of lifecycles) {
      await expect(page.getByTestId(`lifecycle-${key}`).locator("[data-variant]")).toHaveCount(0);
      seen.push(await iconAndLabel(page, `lifecycle-${key}`));
    }
    expect(seen.every(({ label }) => label.length > 0)).toBe(true);
    expect(new Set(seen.map(({ label }) => label)).size).toBe(lifecycles.length);
    const icons = seen.map(({ icon }) => icon);
    expect(new Set(icons).size).toBe(lifecycles.length);
    expect(icons.some((icon) => resultIcons.includes(icon))).toBe(false);
  });

  test("a governing date always carries the date, with an icon only when the state needs attention or has ended", async ({
    page,
  }) => {
    await openGallery(page);

    const dated = [
      { id: "time-0", datetime: "2026-11-28" },
      { id: "time-1", datetime: "2026-12-22" },
      { id: "time-2", datetime: "2027-01-14" },
      { id: "time-3", datetime: "2026-11-02T06:00:00Z" },
      { id: "time-4", datetime: "2026-12-31" },
    ];
    for (const { id, datetime } of dated) {
      const specimen = page.getByTestId(id);
      await expect(specimen.locator("svg")).toHaveCount(1);
      await expect(specimen.locator(`time[datetime="${datetime}"]`)).toHaveCount(1);
      await expect(specimen.locator("[data-variant]")).toHaveCount(0);
    }

    const plain = page.getByTestId("time-5");
    await expect(plain.locator("svg")).toHaveCount(0);
    await expect(plain.locator('time[datetime="2027-01-14"]')).toHaveCount(1);

    const missing = page.getByTestId("time-6");
    await expect(missing.locator("svg")).toHaveCount(0);
    await expect(missing.locator("time")).toHaveCount(0);
  });
});

test.describe("page header", () => {
  test("puts the actions on the heading's row from 1024 px", async ({ page }) => {
    await page.setViewportSize({ width: DESKTOP_WIDTH, height: VIEWPORT_HEIGHT });
    await openGallery(page);

    const heading = await page.getByRole("heading", { level: 1 }).boundingBox();
    const primary = await page.getByRole("button", { name: "New control" }).boundingBox();
    const menu = await page.getByRole("button", { name: "More actions" }).boundingBox();
    expect(heading && primary && menu).toBeTruthy();
    if (!heading || !primary || !menu) return;
    expect(primary.y).toBeLessThan(heading.y + heading.height);
    expect(primary.x).toBeGreaterThan(heading.x);
    expect(primary.x).toBeLessThan(menu.x);
    expect(menu.x + menu.width).toBeGreaterThan(DESKTOP_WIDTH / 2);
  });

  test("stacks the actions under the description below 1024 px", async ({ page }) => {
    await page.setViewportSize({ width: TABLET_WIDTH, height: VIEWPORT_HEIGHT });
    await openGallery(page);

    const heading = await page.getByRole("heading", { level: 1 }).boundingBox();
    const description = await page.getByText("People, identifiers, dates and statuses").boundingBox();
    const primary = await page.getByRole("button", { name: "New control" }).boundingBox();
    const menu = await page.getByRole("button", { name: "More actions" }).boundingBox();
    expect(heading && description && primary && menu).toBeTruthy();
    if (!heading || !description || !primary || !menu) return;
    expect(primary.y).toBeGreaterThanOrEqual(description.y + description.height);
    expect(Math.abs(primary.x - heading.x)).toBeLessThanOrEqual(1);
    expect(Math.abs(menu.x + menu.width - (heading.x + heading.width))).toBeLessThanOrEqual(1);
  });

  test("reaches the primary action first from the keyboard", async ({ page }) => {
    await openGallery(page);
    await page.keyboard.press("Tab");
    await expect(page.getByRole("button", { name: "New control" })).toBeFocused();
  });
});

test.describe("icons", () => {
  test("every registered icon renders a glyph, never its own name", async ({ page }) => {
    await openGallery(page);

    const names = await page.locator("[data-icon]").evaluateAll((nodes) => nodes.map((node) => node.getAttribute("data-icon")));
    expect(names.length).toBeGreaterThan(0);
    for (const name of names) {
      const icon = page.locator(`[data-icon="${name}"] .astryx-icon`);
      await expect(icon).toHaveCount(1);
      await expect(icon.locator("svg")).toHaveCount(1);
      expect((await icon.innerText()).trim()).toBe("");
    }
  });
});

for (const mode of ["light", "dark"] as const) {
  test(`has no accessibility violations in ${mode} mode`, async ({ page }) => {
    await openGallery(page, mode);
    await expect(page.locator("html")).toHaveAttribute("data-theme", mode);
    const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag22aa"]));
    expect(results.violations).toEqual([]);
  });
}
