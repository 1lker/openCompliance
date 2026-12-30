// Takes the README's images (docs/images/*.png): the hero, one picture per feature and the phone strip, and the full
// screenshots the website uses.
//
// Needs: a running instance with the example workspace (APPROVAL_EXAMPLE=true, see
// docs/approval-example.md) and the web app's packages (pnpm --dir apps/web install, with
// Playwright's Chromium).
//
//   node scripts/capture-readme-images.mjs --base http://127.0.0.1:3000 [--out docs/images]
//
// Afterwards run website/scripts/images.py, which makes the website's copies from these files.
import { writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const { chromium } = createRequire(join(root, "apps/web/package.json"))("@playwright/test");

function option(name, fallback) {
  const index = process.argv.indexOf(`--${name}`);
  return index > 0 && process.argv[index + 1] ? process.argv[index + 1] : fallback;
}
const base = option("base", "").replace(/\/$/, "");
const out = resolve(option("out", join(root, "docs/images")));
if (!base) {
  console.error("Usage: node scripts/capture-readme-images.mjs --base http://127.0.0.1:<port> [--out docs/images]");
  process.exit(2);
}

const CONTROL = "Independent approval of production changes";
// The check the Evidence screenshot opens beside the list: a real pull request of this repository, with its observations.
const CHECK = /^Change approval #712/;
/** The failed test the README shows with what failed and why it matters. */
const FAILED_TEST = "/tests?rule=aws-iam-admin-users-mfa";
const ENGAGEMENT = "SOC 2 change approval review, December 2026";
// The same browser identity on every machine, so the search field's shortcut hint does not change.
const USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/** How far left of the middle the pointer scrolls the list, so it is not over the record's panel. */
const SCROLL_BACK_OFFSET = 120;

const browser = await chromium.launch();
const dataUrl = (buffer) => `data:image/png;base64,${buffer.toString("base64")}`;

/** A signed-in operator of the example workspace at one viewport and appearance. */
async function session(width, height, mode) {
  const context = await browser.newContext({
    viewport: { width, height },
    deviceScaleFactor: 2,
    userAgent: USER_AGENT,
    colorScheme: mode,
    reducedMotion: "reduce",
    locale: "en-GB",
    timezoneId: "UTC",
  });
  await context.addInitScript((appearance) => {
    localStorage.setItem("open-compliance.appearance.v4", JSON.stringify({ mode: appearance, accent: "indigo" }));
    Object.defineProperty(navigator, "platform", { get: () => "Linux x86_64" });
  }, mode);
  const page = await context.newPage();
  await page.goto(`${base}/`);
  await page.getByRole("button", { name: /ilker/i }).first().click();
  await page.getByText("Next audit").first().waitFor({ state: "visible", timeout: 30_000 });
  /** Opens a path and returns its screenshot once `ready` text is on screen and loading has ended. */
  const shot = async (path, ready, open) => {
    await page.goto(base + path);
    if (open) await page.getByRole("link", { name: open }).first().click();
    await page.getByText(ready).first().waitFor({ state: "visible", timeout: 30_000 });
    await page.waitForLoadState("networkidle").catch(() => {});
    await page.locator('[aria-busy="true"]').first().waitFor({ state: "detached", timeout: 30_000 }).catch(() => {});
    if (open) {
      // Opening a record moves the list behind it a little, which cuts the first group's heading.
      await page.mouse.move(width / 2 - SCROLL_BACK_OFFSET, height / 2);
      await page.mouse.wheel(0, -height);
    }
    await page.mouse.move(width - 1, height - 1);
    await page.waitForTimeout(600);
    return page.screenshot();
  };
  await page.goto(`${base}/controls`);
  // On a wide screen the register's link opens the control's side panel (?peek=control:<id>); the screenshots show its own page.
  const link = new URL(await page.getByRole("link", { name: CONTROL }).first().getAttribute("href"), base);
  const peek = link.searchParams.get("peek");
  const control = peek ? `/controls/${peek.split(":")[1]}` : link.pathname;
  /** The path of the example engagement's own page; its row opens the side panel, whose address holds the ID. */
  const engagement = async () => {
    await page.goto(`${base}/audits/engagements`);
    await page.getByText(ENGAGEMENT).first().click();
    await page.waitForURL(/peek=/);
    return `/audits/engagements?engagement=${new URL(page.url()).searchParams.get("peek")}`;
  };
  return { shot, control, engagement, close: () => context.close() };
}

/** Renders a page built here from constants and the screenshots taken above. */
async function render(html, width, height, name) {
  const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 2 });
  await page.setContent(html, { waitUntil: "load" }); // nosemgrep
  await page.evaluate(() => document.fonts.ready);
  await page.screenshot({ path: join(out, `${name}.png`) });
  await page.close();
  console.log(`${name}.png`);
}

const PHONE = { width: 360, height: 780, gap: 30 };
function phoneStrip(screens, dark) {
  const width = PHONE.gap + screens.length * (PHONE.width + PHONE.gap);
  const images = screens.map((screen) => `<img src="${dataUrl(screen)}" width="${PHONE.width}" height="${PHONE.height}">`).join("");
  const html = `<!doctype html><html><head><style>* { margin: 0; }
    body { display: flex; gap: ${PHONE.gap}px; padding: ${PHONE.gap}px; background: ${dark ? "#0b0b10" : "#eef0f6"}; } img { display: block; }
    </style></head><body>${images}</body></html>`;
  return [html, width, PHONE.height + 2 * PHONE.gap];
}

// A window on a soft ground, sized so its text stays readable at the README's width. The numbers are CSS pixels.
const DESKTOP = { width: 1440, height: 900 };
const FEATURE = { width: 1200, height: 550 };
const MARGIN = 40;
/** The public Trust Center has no sidebar and starts with an introduction, so its picture is taller to reach the frameworks. */
const TRUST_CENTER = { width: 1200, height: 860 };
/** The app's panel without the sidebar and the top row, which every picture would repeat. */
const PANEL_LEFT = 258;
const PANEL_TOP = 57;

/** One screenshot as a window on a ground; the window runs off the lower edge, which says that the page goes on. */
function windowOnGround(screen, view, crop, dark) {
  const width = view.width - crop.left - crop.right;
  const height = view.height - crop.top;
  const html = `<!doctype html><html><head><style>* { box-sizing: border-box; margin: 0; }
    body { overflow: hidden; background: ${dark
      ? "radial-gradient(70% 90% at 0% 100%, #16291f, transparent 70%), #101116"
      : "radial-gradient(70% 90% at 0% 100%, #dcebe1, transparent 70%), #eef0f4"}; }
    .window { position: absolute; left: ${MARGIN}px; top: ${MARGIN}px; width: ${width}px; height: ${height}px; overflow: hidden;
      border-radius: 12px 12px 0 0; box-shadow: 0 0 0 1px ${dark ? "#2a2a31" : "#dfe1e7"}, 0 16px 40px -12px rgba(0,0,0,${dark ? ".6" : ".22"}); }
    img { position: absolute; display: block; width: ${view.width}px; left: ${-crop.left}px; top: ${-crop.top}px; }
    </style></head><body><div class="window"><img src="${dataUrl(screen)}"></div></body></html>`;
  return [html, width + 2 * MARGIN, height + MARGIN];
}
/** The hero ends above the setup checklist's connector figure, which counts differently from the README's total. */
const HERO = { width: DESKTOP.width, height: 828 };
const WHOLE = { left: 0, top: 0, right: 0 };
const PANEL = { left: PANEL_LEFT, top: PANEL_TOP, right: 9 };

const save = (name, buffer) => { writeFileSync(join(out, `${name}.png`), buffer); console.log(`${name}.png`); };

for (const mode of ["light", "dark"]) {
  const dark = mode === "dark";
  const suffix = dark ? "-dark" : "";

  // Full screenshots. The website uses them too; Controls, Frameworks and Evidence there in the light appearance only.
  const desktop = await session(DESKTOP.width, DESKTOP.height, mode);
  const home = await desktop.shot("/", "Needs attention");
  save(`home${suffix}`, home);
  await render(...windowOnGround(home, HERO, WHOLE, dark), `hero${suffix}`);
  if (!dark) {
    save("controls", await desktop.shot("/controls", CONTROL));
    save("frameworks", await desktop.shot("/frameworks", "Applicability statements"));
    save("evidence", await desktop.shot("/evidence", "Observations", CHECK));
  }
  await desktop.close();

  const feature = await session(FEATURE.width, FEATURE.height, mode);
  const pictures = [
    ["connectors", "/aws", "Region", PANEL],
    ["test", FAILED_TEST, "MFA for IAM administrators", PANEL],
    ["frameworks", "/frameworks", "Applicability statements", PANEL],
    ["audit", await feature.engagement(), "SOC 2 change approval review", PANEL],
  ];
  for (const [name, path, ready, crop] of pictures) {
    await render(...windowOnGround(await feature.shot(path, ready), FEATURE, crop, dark), `feature-${name}${suffix}`);
  }
  await feature.close();

  const trust = await session(TRUST_CENTER.width, TRUST_CENTER.height, mode);
  const trustCenter = await trust.shot("/trust/approval-example", "Published documents");
  await render(...windowOnGround(trustCenter, TRUST_CENTER, WHOLE, dark), `feature-trust-center${suffix}`);
  await trust.close();

  const phone = await session(PHONE.width, PHONE.height, mode);
  const screens = [
    await phone.shot("/", "Needs attention"),
    await phone.shot("/controls", CONTROL),
    await phone.shot(phone.control, CONTROL),
    await phone.shot("/frameworks", "Applicability statements"),
  ];
  await phone.close();
  await render(...phoneStrip(screens, dark), `phone-${mode}`);
}
await browser.close();
