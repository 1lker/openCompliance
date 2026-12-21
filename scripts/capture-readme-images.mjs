// Takes the README's screenshots, phone strip and banner (docs/images/*.png).
//
// Needs: a running instance with the example workspace (APPROVAL_EXAMPLE=true, see
// docs/approval-example.md) and the web app's packages (pnpm --dir apps/web install, with
// Playwright's Chromium).
//
//   node scripts/capture-readme-images.mjs --base http://127.0.0.1:3000 [--out docs/images]
//
// Afterwards run website/scripts/images.py, which makes the website's copies from these files.
import { readFileSync } from "node:fs";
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

// The numbers the banner states. README.md, scripts/record-demo.mjs and the website state them too.
const FRAMEWORKS = 30;
const CONNECTORS = 57;
const CONTROL = "Independent approval of production changes";
// The check the Evidence screenshot opens beside the list: a real pull request of this repository, with its observations.
const CHECK = /^Change approval #712/;
// The same browser identity on every machine, so the search field's shortcut hint does not change.
const USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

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
    await page.mouse.move(width - 1, height - 1);
    await page.waitForTimeout(600);
    return page.screenshot();
  };
  await page.goto(`${base}/controls`);
  // On a wide screen the register's link opens the control's side panel (?peek=control:<id>); the screenshots show its own page.
  const link = new URL(await page.getByRole("link", { name: CONTROL }).first().getAttribute("href"), base);
  const peek = link.searchParams.get("peek");
  const control = peek ? `/controls/${peek.split(":")[1]}` : link.pathname;
  return { shot, control, close: () => context.close() };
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

const inter = readFileSync(join(root, "website/assets/fonts/inter-latin.woff2")).toString("base64");
const SCALE = 0.727; // the banner shows each 1440 px screenshot at this size
const glyph = (ring, dot) => `<svg width="38" height="38" viewBox="0 0 64 64"><path d="M51.41 27.16A20 20 0 1 1 36.84 12.59" fill="none" stroke="${ring}" stroke-width="9.5"/><circle cx="46.14" cy="17.86" r="6" fill="${dot}"/></svg>`;
/** One tilted card: the part of a screenshot that starts at (fromX, fromY), which leaves out the sidebar and the top row. */
const card = (screen, dark, fromX, fromY, left, top, width, height) =>
  `<div class="card ${dark ? "d" : "l"}" style="left:${left}px;top:${top}px;width:${width}px;height:${height}px"><div class="clip">` +
  `<img src="${dataUrl(screen)}" style="width:${1440 * SCALE}px;left:${-fromX * SCALE}px;top:${-fromY * SCALE}px"></div></div>`;
function banner(shots, dark) {
  const accent = dark ? "#6cc896" : "#1d6b45";
  const own = dark ? shots.dark : shots.light;
  const other = dark ? shots.light : shots.dark;
  return `<!doctype html><html><head><style>
@font-face { font-family: Inter; src: url(data:font/woff2;base64,${inter}) format("woff2"); font-weight: 100 900; }
* { box-sizing: border-box; margin: 0; }
body { width: 1200px; height: 600px; overflow: hidden; position: relative; font-family: Inter, sans-serif; -webkit-font-smoothing: antialiased;
  color: ${dark ? "#fafafa" : "#18181b"};
  background: ${dark
    ? "radial-gradient(60% 70% at 0% 100%, rgba(29,107,69,.38), transparent 70%), radial-gradient(40% 40% at 100% 0%, rgba(29,107,69,.22), transparent 70%), #0b0b10"
    : "radial-gradient(60% 70% at 0% 100%, #dcebe1, transparent 70%), #f6f7f9"}; }
.brand { position: absolute; left: 72px; top: 67px; display: flex; align-items: center; gap: 12px; font-size: 22.5px; font-weight: 600; letter-spacing: -0.01em; }
h1 { position: absolute; left: 72px; top: 139px; font-size: 59px; line-height: 59px; font-weight: 760; letter-spacing: -0.04em; white-space: nowrap; }
h1 span { color: ${accent}; }
p { position: absolute; left: 72px; top: 402px; width: 450px; font-size: 19.5px; line-height: 27.5px; color: ${dark ? "#a1a1aa" : "#52525b"}; }
.chips { position: absolute; left: 72px; top: 514px; display: flex; gap: 8px; }
.chips div { height: 33px; padding: 0 11px; display: flex; align-items: center; border-radius: 999px; font-size: 14px; font-weight: 600; white-space: nowrap;
  border: 1px solid ${dark ? "#2a2a31" : "#e4e4e7"}; background: ${dark ? "#17171c" : "#fff"}; }
.chips b { font-weight: 600; color: ${accent}; margin-right: 5px; }
.card { position: absolute; overflow: hidden; border-radius: 13px; transform: rotate(-1.6deg); transform-origin: 0 0; box-shadow: 0 30px 60px -20px rgba(0,0,0,${dark ? ".6" : ".28"}); }
.card.l { background: #fff; border: 1px solid #e4e4e7; }
.card.d { background: rgb(20,21,26); border: 1px solid #2a2a31; }
.clip { position: absolute; left: 40px; top: 0; right: 0; bottom: 0; overflow: hidden; }
.card img { position: absolute; display: block; }
</style></head><body>
<div class="brand">${glyph(dark ? "#f1efe8" : "#1c1b18", accent)}Open Compliance</div>
<h1>Compliance,<br>automated.<br><span>On your own<br>servers.</span></h1>
<p>Open-source compliance automation. Connect your stack, collect evidence on a schedule and hand your auditor everything in one place.</p>
<div class="chips"><div><b>${FRAMEWORKS}</b>frameworks</div><div><b>${CONNECTORS}</b>connectors</div><div>Self-hosted</div><div>Apache 2.0</div></div>
${card(own.frameworks, dark, 277, 64, 711, 38, 620, 300)}
${card(other.controls, !dark, 277, 64, 638, 205, 700, 500)}
${card(own.evidence, dark, 277, 64, 793, 369, 520, 320)}
</body></html>`;
}

const { writeFileSync } = await import("node:fs");
const shots = {};
for (const mode of ["light", "dark"]) {
  const suffix = mode === "dark" ? "-dark" : "";
  const save = (name, buffer) => { writeFileSync(join(out, `${name}.png`), buffer); console.log(`${name}.png`); return buffer; };
  const desktop = await session(1440, 900, mode);
  const frameworks = await desktop.shot("/frameworks", "Applicability statements");
  const controls = await desktop.shot("/controls", CONTROL);
  const evidence = await desktop.shot("/evidence", "Observations", CHECK);
  shots[mode] = { frameworks, controls, evidence };
  save(`home${suffix}`, await desktop.shot("/", "Needs attention"));
  save(`controls${suffix}`, controls);
  save(`record${suffix}`, await desktop.shot(desktop.control, "Evidence items"));
  save(`frameworks${suffix}`, frameworks);
  save(`trust-center${suffix}`, await desktop.shot("/trust-center", "Trust Center"));
  // Evidence and Audits are in the README in the light appearance only.
  if (mode === "light") {
    save("evidence", evidence);
    save("audits", await desktop.shot("/audits", "Audits"));
  }
  await desktop.close();

  const phone = await session(PHONE.width, PHONE.height, mode);
  const screens = [
    await phone.shot("/", "Needs attention"),
    await phone.shot("/controls", CONTROL),
    await phone.shot(phone.control, "Evidence items"),
    await phone.shot("/frameworks", "Applicability statements"),
  ];
  await phone.close();
  await render(...phoneStrip(screens, mode === "dark"), `phone-${mode}`);
}
for (const dark of [false, true]) await render(banner(shots, dark), 1200, 600, `banner-${dark ? "dark" : "light"}`);
await browser.close();
