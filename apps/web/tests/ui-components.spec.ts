import { expect, test, type Page } from "@playwright/test";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";

/**
 * The shared display components are tested through the gallery page, which only
 * the Vite dev server serves. Against the built application the page does not
 * exist and these tests skip.
 */
const GALLERY_PATH = "/ui-gallery.html";
const GALLERY_READY_MS = 10_000;
const NARROWEST_WIDTH = 320;
const VIEWPORT_HEIGHT = 900;
const storageKey = "open-compliance.appearance";

const fingerprint = `sha256:4be1a07f6d9c2e51b83a0f4c7d29e6b1a5c38d70f4e92b6a1c05d83e7f2ac09a`;

let galleryServed: boolean | undefined;

async function requireGallery(page: Page) {
  if (galleryServed === undefined) {
    const response = await page.request.get(GALLERY_PATH);
    const status = response.status();
    if (status === 404) {
      galleryServed = false;
    } else if (status === 200) {
      const body = await response.text();
      if (body.includes("/src/ui/gallery/")) {
        galleryServed = true;
      } else if (body.includes("<title>Open Compliance</title>")) {
        // Built SPA fallback (e.g. open-compliance-api serving dist/index.html for unknown paths).
        galleryServed = false;
      } else {
        throw new Error(`Unexpected 200 response probing ${GALLERY_PATH}; expected the UI gallery or built app shell.`);
      }
    } else {
      throw new Error(`Unexpected HTTP ${status} probing ${GALLERY_PATH}.`);
    }
  }
  test.skip(!galleryServed, "The UI gallery is served by the Vite dev server only.");
}

async function openGallery(page: Page, mode: "light" | "dark" = "light") {
  await requireGallery(page);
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
  await expect(page.locator("main.gallery")).toBeVisible({ timeout: GALLERY_READY_MS });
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
  // The form each state must take, stated here rather than read from the components.
  const expectedForms: Record<string, string> = {
    "result-failed": "badge",
    "result-insufficient_evidence": "badge",
    "result-passed": "done",
    "result-not_applicable": "plain",
    "result-not_run": "plain",
    "health-verified": "on",
    "health-configured": "on",
    "health-degraded": "attention",
    "health-revoked": "attention",
    "health-failing": "failure",
    "health-not_configured": "plain",
    "coverage-covered": "done",
    "coverage-partial": "attention",
    "coverage-not_covered": "attention",
    "coverage-not_assessed": "attention",
    "coverage-no_control": "attention",
    "disposition-pending_review": "progress",
    "disposition-follow_up_requested": "progress",
    "disposition-accepted": "done",
    "disposition-exception_noted": "done",
    "disposition-follow_up_resolved": "done",
    "lifecycle-record-active": "on",
    "lifecycle-policy-in_force": "on",
    "lifecycle-record-draft": "plain",
    "lifecycle-record-revoked": "plain",
    "lifecycle-record-retired": "plain",
    "lifecycle-record-in_review": "progress",
    "lifecycle-record-approved": "done",
    "lifecycle-vendor-proposed": "progress",
    "lifecycle-vendor-in_use": "on",
    "lifecycle-finding-awaiting_report": "progress",
    "lifecycle-finding-finding_confirmed": "attention",
    "lifecycle-finding-still_open": "attention",
    "lifecycle-finding-resolved": "done",
    "lifecycle-remediation-open": "progress",
    "lifecycle-remediation-verified": "done",
    "lifecycle-remediation-needs_owner": "attention",
    "lifecycle-engagement-access_scheduled": "plain",
    "lifecycle-engagement-released": "on",
    "lifecycle-engagement-completed": "done",
    "lifecycle-stored_file-reference_only": "plain",
    "lifecycle-exception-pending": "progress",
    "lifecycle-exception-rejected": "plain",
    "lifecycle-delivery-failed": "failure",
    "lifecycle-test-disabled": "plain",
    "time-0": "attention",
    "time-1": "plain",
    "time-2": "attention",
    "time-3": "attention",
    "time-4": "plain",
    "time-5": "plain",
    "time-10": "plain",
  };

  test("each state takes the form of what the reader must notice", async ({ page }) => {
    await openGallery(page);
    for (const [id, form] of Object.entries(expectedForms)) {
      await expect(page.getByTestId(id).locator("[data-status-form]"), id).toHaveAttribute("data-status-form", form);
    }
  });

  test("only a failed check and insufficient evidence are badges, tinted and readable in both modes", async ({ page }) => {
    for (const mode of ["light", "dark"] as const) {
      await openGallery(page, mode);
      const badges = page.locator("main.gallery .astryx-badge");
      await expect(badges).toHaveCount(2);
      await expect(page.getByTestId("result-failed").locator(".astryx-badge")).toHaveAttribute("data-variant", "error");
      await expect(page.getByTestId("result-insufficient_evidence").locator(".astryx-badge"))
        .toHaveAttribute("data-variant", "warning");
      for (const id of ["result-failed", "result-insufficient_evidence"]) {
        const badge = page.getByTestId(id).locator(".astryx-badge");
        await expect(badge.locator("svg")).toHaveCount(1);
        const ratio = await badge.evaluate((element) => {
          const channel = (value: number) => {
            const scaled = value / 255;
            return scaled <= 0.04045 ? scaled / 12.92 : ((scaled + 0.055) / 1.055) ** 2.4;
          };
          const parse = (value: string) => {
            const probe = document.createElement("canvas").getContext("2d")!;
            probe.fillStyle = value;
            probe.fillRect(0, 0, 1, 1);
            return [...probe.getImageData(0, 0, 1, 1).data];
          };
          const surface = (node: Element | null): number[] => {
            for (let current = node; current; current = current.parentElement) {
              const [r, g, b, a] = parse(getComputedStyle(current).backgroundColor);
              if (a === 255) return [r!, g!, b!];
            }
            return [255, 255, 255];
          };
          const [br, bg, bb, ba] = parse(getComputedStyle(element).backgroundColor);
          const [sr, sg, sb] = surface(element.parentElement);
          const alpha = ba! / 255;
          const fill = [br! * alpha + sr! * (1 - alpha), bg! * alpha + sg! * (1 - alpha), bb! * alpha + sb! * (1 - alpha)];
          const [tr, tg, tb] = parse(getComputedStyle(element).color);
          const luminance = ([r, g, b]: number[]) => 0.2126 * channel(r!) + 0.7152 * channel(g!) + 0.0722 * channel(b!);
          const [light, dark] = [luminance([tr!, tg!, tb!]), luminance(fill)].sort((x, y) => y - x);
          return (light! + 0.05) / (dark! + 0.05);
        });
        expect(ratio, `${mode} ${id}`).toBeGreaterThanOrEqual(4.5);
      }
    }
  });

  test("a value the client does not know draws a plain mark instead of breaking the screen", async ({ page }) => {
    // Where the gallery page is served, a family that throws on the value must fail this test, not skip it.
    await requireGallery(page);
    await page.goto(GALLERY_PATH);
    await expect(page.locator("main.gallery")).toBeVisible({ timeout: GALLERY_READY_MS });
    const unknown = ["result", "health", "coverage", "disposition", "lifecycle", "time", "setup-stage"].map((family) => `unknown-${family}`);
    for (const id of unknown) {
      const mark = page.getByTestId(id).locator("[data-status-form]");
      await expect(mark, id).toHaveAttribute("data-status-form", "plain");
      await expect(mark.locator("svg, .astryx-badge"), id).toHaveCount(0);
      await expect(page.getByTestId(id), id).not.toContainText("awaiting_countersignature");
    }
  });

  test("a status mark never stands without its word", async ({ page }) => {
    await openGallery(page);
    const marks = page.locator("main.gallery [data-status-form]");
    const count = await marks.count();
    expect(count).toBeGreaterThan(0);
    for (let index = 0; index < count; index += 1) {
      expect((await marks.nth(index).innerText()).trim().length).toBeGreaterThan(0);
    }
  });

  test("a governing date always carries the date", async ({ page }) => {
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
      await expect(specimen.locator(`time[datetime="${datetime}"]`)).toHaveCount(1);
      await expect(specimen.locator(".astryx-badge")).toHaveCount(0);
    }

    const plain = page.getByTestId("time-5");
    await expect(plain.locator('[data-status-form="plain"] svg')).toHaveCount(1);
    await expect(plain.locator('time[datetime="2027-01-14"]')).toHaveCount(1);

    const missing = page.getByTestId("time-6");
    await expect(missing.locator("svg")).toHaveCount(0);
    await expect(missing.locator("time")).toHaveCount(0);
  });

  test("renders non-overdue dates plain with a clock and no darker than Due soon in light and dark mode", async ({ page }) => {
    for (const mode of ["light", "dark"] as const) {
      await openGallery(page, mode);
      const dueSoon = page.getByTestId("time-1");
      const upcoming = page.getByTestId("time-5");
      await expect(dueSoon.locator('[data-status-form="plain"] svg')).toHaveCount(1);
      await expect(upcoming.locator('[data-status-form="plain"] svg')).toHaveCount(1);
      const [dueSoonColor, upcomingColor] = await Promise.all([
        dueSoon.locator("time").evaluate((el) => getComputedStyle(el).color),
        upcoming.locator("time").evaluate((el) => getComputedStyle(el).color),
      ]);
      expect(upcomingColor, mode).toBe(dueSoonColor);
    }
  });

  test("aligns a wrapped overdue mark to the first line and clips middots at every line break", { tag: "@webkit" }, async ({ page }) => {
    await openGallery(page);
    const specimen = page.getByTestId("time-lateness");
    await expect(specimen.getByText("Overdue · due 28 Nov 2026 · 5 days late")).toBeVisible();

    const body = specimen.locator(".gallery-specimen-body");
    const measured = await body.evaluate((container) => {
      const el = container as HTMLElement;
      const mark = el.querySelector<HTMLElement>(".oc-status-mark");
      const partsBox = el.querySelector<HTMLElement>(".oc-due-parts");
      const first = el.querySelector<HTMLElement>(".oc-due-part-first");
      const trailing = [...el.querySelectorAll<HTMLElement>(".oc-due-part")];
      if (!mark || !partsBox || !first || trailing.length < 2) {
        return { ok: false as const, reason: "missing due-parts structure" };
      }
      const firstRect = first.getBoundingClientRect();
      const secondRect = trailing[0]!.getBoundingClientRect();
      const thirdRect = trailing[1]!.getBoundingClientRect();
      const markRect = mark.getBoundingClientRect();
      const partsRect = partsBox.getBoundingClientRect();
      const prefixWidth = partsRect.left - markRect.left;
      const twoLineWidth = Math.ceil(prefixWidth + (secondRect.right - firstRect.left) + 8);
      const threeLineWidth = Math.ceil(prefixWidth + Math.max(firstRect.width, secondRect.width, thirdRect.width));
      return { ok: true as const, twoLineWidth, threeLineWidth };
    });
    expect(measured.ok, measured.ok ? undefined : measured.reason).toBe(true);
    if (!measured.ok) return;

    for (const [expectedLines, width] of [[2, measured.twoLineWidth], [3, measured.threeLineWidth]] as const) {
      const check = await body.evaluate((container, maxWidth) => {
        const el = container as HTMLElement;
        el.style.width = `${maxWidth}px`;
        try {
          const mark = el.querySelector<HTMLElement>(".oc-status-mark")!;
          const partsBox = el.querySelector<HTMLElement>(".oc-due-parts")!;
          const first = el.querySelector<HTMLElement>(".oc-due-part-first")!;
          const trailing = [...el.querySelectorAll<HTMLElement>(".oc-due-part")];
          const allParts = [first, ...trailing];
          const boxRect = partsBox.getBoundingClientRect();
          const markRect = mark.getBoundingClientRect();
          const firstRect = first.getBoundingClientRect();
          const lineCount = new Set(allParts.map((part) => Math.round(part.getBoundingClientRect().top))).size;
          const markCenterY = markRect.top + markRect.height / 2;
          const iconOnFirstLine = markCenterY >= firstRect.top && markCenterY <= firstRect.bottom;
          const sepChecks = trailing.map((part, idx) => {
            const sep = part.querySelector<HTMLElement>(".oc-due-sep");
            if (!sep) return { ok: false, reason: `missing separator ${idx}` };
            const prevRect = allParts[idx]!.getBoundingClientRect();
            const partRect = part.getBoundingClientRect();
            const sepRect = sep.getBoundingClientRect();
            const startsNewLine = partRect.top > prevRect.top + 4;
            if (startsNewLine) {
              const clipped = sepRect.right <= boxRect.left + 0.5 && getComputedStyle(partsBox).overflowX !== "visible";
              return { ok: clipped, reason: clipped ? "" : `wrapped sep not clipped: sep.right=${sepRect.right} box.left=${boxRect.left}` };
            }
            const between = sepRect.left >= prevRect.right - 0.5
              && sepRect.left >= boxRect.left - 0.5
              && sepRect.right <= partRect.right + 0.5;
            return { ok: between, reason: between ? "" : `inline sep misaligned: sep=[${sepRect.left},${sepRect.right}] prev.right=${prevRect.right}` };
          });
          return { lineCount, iconOnFirstLine, sepChecks };
        } finally {
          el.style.width = "";
        }
      }, width);

      expect(check.lineCount, `width=${width}`).toBe(expectedLines);
      expect(check.iconOnFirstLine, `width=${width}`).toBe(true);
      for (const sepCheck of check.sepChecks) {
        expect(sepCheck.ok, `width=${width}: ${sepCheck.reason}`).toBe(true);
      }
    }
  });
});

test.describe("not set up", () => {
  test("offers an operator Setup check and tells everyone else whom to ask, in both modes", async ({ page }) => {
    for (const mode of ["light", "dark"] as const) {
      await openGallery(page, mode);
      await expectNotSetUp(page.getByTestId("not-set-up-operator").getByRole("group", { name: "Document storage" }), { isOperator: true });
      await expect(page.getByTestId("not-set-up-operator").getByRole("heading", { name: "Document storage", level: 3 })).toBeVisible();
      await expectNotSetUp(page.getByTestId("not-set-up-member").getByRole("group", { name: "Follow-up drafting" }), { isOperator: false });
      const labelled = page.getByTestId("not-set-up-labelled-by");
      const labelledGroup = labelled.getByRole("group", { name: "Rippling" });
      await expectNotSetUp(labelledGroup, { isOperator: true });
      await expect(labelledGroup.getByRole("heading")).toHaveCount(0);
      await expect(labelledGroup).not.toContainText("Rippling");
      await expect(labelledGroup).toHaveAttribute("aria-labelledby", "gallery-not-set-up-heading");
      const results = await scanAccessibility(page, (axe) => axe.include('[data-testid^="not-set-up"]'));
      expect(results.violations).toEqual([]);
    }
  });

  test("omits Setup check when inSetupCheck is false and renders a non-heading label when headingLevel is omitted or 4", async ({ page }) => {
    await openGallery(page);
    const notInSetupCheck = page.getByTestId("not-set-up-not-in-setup-check").getByRole("group", { name: "Audit handoff signing" });
    await expectNotSetUp(notInSetupCheck, { isOperator: true, inSetupCheck: false });
    await expect(notInSetupCheck.getByRole("heading")).toHaveCount(0);

    const deprecatedLevel = page.getByTestId("not-set-up-deprecated-level").getByRole("group", { name: "Scheduled collection" });
    await expectNotSetUp(deprecatedLevel, { isOperator: true, inSetupCheck: false });
    await expect(deprecatedLevel.getByRole("heading")).toHaveCount(0);
    await expect(deprecatedLevel.locator("h4")).toHaveCount(0);
  });
});

test.describe("page failures", () => {
  test("announces denied, refresh, and load failures, wires Retry, and never allows dismissal", async ({ page }) => {
    for (const mode of ["light", "dark"] as const) {
      await openGallery(page, mode);

      const denied = page.getByTestId("page-failure-denied");
      const deniedAlert = denied.getByRole("alert");
      await expect(deniedAlert).toBeVisible();
      await expect(deniedAlert.getByRole("heading", { name: "Audit engagements unavailable", level: 3 })).toBeVisible();
      await expect(deniedAlert).toContainText("Ask an operator of this workspace for access.");
      await expect(denied.getByRole("button")).toHaveCount(0);

      const refresh = page.getByTestId("page-failure-refresh");
      const refreshStatus = refresh.getByRole("status");
      await expect(refreshStatus).toBeVisible();
      await expect(refreshStatus.getByRole("heading")).toHaveCount(0);
      await expect(refreshStatus).toContainText("Could not refresh controls");
      await expect(refreshStatus.locator('time[datetime="2026-12-03T09:00:00Z"]')).toHaveCount(1);
      await expect(refresh.getByRole("button")).toHaveCount(1);
      await expect(refresh).toContainText("Refresh retry count: 0");
      await refresh.getByRole("button", { name: "Retry" }).click();
      await expect(refresh).toContainText("Refresh retry count: 1");

      for (const testId of ["page-failure-refresh-invalid-loaded-at", "page-failure-refresh-epoch-string"]) {
        const invalidTimestamp = page.getByTestId(testId);
        const invalidStatus = invalidTimestamp.getByRole("status");
        await expect(invalidStatus).toBeVisible();
        await expect(invalidStatus).toContainText("The latest data could not be loaded.");
        await expect(invalidStatus).not.toContainText(/Showing data from|1970|Not available/i);
        await expect(invalidStatus.locator("time")).toHaveCount(0);
        await expect(invalidTimestamp.getByRole("button", { name: "Retry" })).toBeVisible();
        await expect(invalidTimestamp.getByRole("button")).toHaveCount(1);
      }

      const load = page.getByTestId("page-failure-load");
      const loadAlert = load.getByRole("alert");
      await expect(loadAlert).toBeVisible();
      await expect(loadAlert.getByRole("heading", { name: "Could not load controls", level: 3 })).toBeVisible();
      await expect(loadAlert).toContainText("The control register could not be read. Try again.");
      await expect(load.getByRole("button")).toHaveCount(1);
      await expect(load).toContainText("Load retry count: 0");
      await load.getByRole("button", { name: "Retry" }).click();
      await expect(load).toContainText("Load retry count: 1");

      const results = await scanAccessibility(page, (axe) => axe.include('[data-testid^="page-failure"]'));
      expect(results.violations).toEqual([]);
    }
  });
});

test.describe("page header", { tag: "@webkit" }, () => {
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
  test(`has no accessibility violations in ${mode} mode`, { tag: "@narrow" }, async ({ page }) => {
    await openGallery(page, mode);
    await expect(page.locator("html")).toHaveAttribute("data-theme", mode);
    const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag22aa"]));
    expect(results.violations).toEqual([]);
  });
}
